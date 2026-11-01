import asyncio
import hmac
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import Settings
from .delivery import BounceProcessor, DeliveryTestService
from .dns_checks import DNSClient
from .exports import export_results, parse_csv, preview_csv
from .jobs import JobRunner
from .models import Status, VerificationResult
from .monitor import BounceMonitor
from .orchestrator import VerificationOrchestrator
from .repository import VerificationRepository
from .security import RequestSizeLimit
from .smtp_checks import CatchAllDetector, PublicAddressPolicy, SMTPVerifier


class VerifyRequest(BaseModel):
    email: str = Field(max_length=320)


class BulkRequest(BaseModel):
    emails: list[str] = Field(min_length=1, max_length=10000)
    name: str = Field(default="Pasted addresses", max_length=200)


class DeliveryRequest(BaseModel):
    result_id: str
    request_id: UUID
    authorized: bool = False


def create_app(settings: Settings | None = None, engine: VerificationOrchestrator | None = None) -> FastAPI:
    settings = settings or Settings()
    repository = VerificationRepository(settings.database)
    dns = DNSClient(settings.dns_timeout)
    smtp = SMTPVerifier(settings, PublicAddressPolicy(dns))
    engine = engine or VerificationOrchestrator(settings, dns, smtp, CatchAllDetector(smtp))
    runner = JobRunner(repository, engine, settings.concurrency)
    delivery = DeliveryTestService(settings, dns, repository)
    bounces = BounceProcessor(repository, delivery.lock)
    monitor = BounceMonitor(settings, repository, bounces)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        await runner.start()
        await monitor.start()
        yield
        await monitor.stop()
        await runner.stop()

    app = FastAPI(title="Mail Signal API", version="0.1.0", lifespan=lifespan)
    app.add_middleware(RequestSizeLimit, limit=settings.max_upload_bytes + 16384)
    single_slots = asyncio.Semaphore(settings.concurrency * 2)
    app.state.repository = repository
    app.state.runner = runner
    app.state.settings = settings
    key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

    async def authorize(request: Request, supplied_key: str | None = Depends(key_header)) -> None:
        if settings.api_key:
            supplied = supplied_key or ""
            if not hmac.compare_digest(supplied.encode(), settings.api_key.encode()):
                raise HTTPException(401, "A valid X-API-Key is required")
        elif not request.client or request.client.host not in ("127.0.0.1", "::1"):
            raise HTTPException(403, "Remote access requires EV_API_KEY")

    @app.middleware("http")
    async def browser_safety(request: Request, call_next):
        origin = request.headers.get("origin")
        if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
            return JSONResponse({"detail": "Cross-origin access is not allowed"}, status_code=403)
        if not settings.api_key and request.url.hostname not in ("localhost", "127.0.0.1", "::1"):
            return JSONResponse({"detail": "Unrecognized local host"}, status_code=403)
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > settings.max_upload_bytes + 16384:
            return JSONResponse({"detail": "Request body exceeds size limit"}, status_code=413)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if request.url.path in ("/docs", "/redoc"):
            response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data: https://fastapi.tiangolo.com; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store"
        return response

    protected = [Depends(authorize)]

    @app.get("/api/health", dependencies=protected)
    def health():
        return {"status": "ok", "smtp_enabled": settings.smtp_enabled, "delivery_enabled": settings.delivery_enabled,
                "concurrency": settings.concurrency, "max_bulk_rows": settings.max_bulk_rows}

    @app.post("/api/verify", response_model=VerificationResult, dependencies=protected)
    async def verify(body: VerifyRequest):
        try:
            await asyncio.wait_for(single_slots.acquire(), timeout=0.1)
        except TimeoutError as error:
            raise HTTPException(429, "Verification queue is busy; retry later") from error
        try:
            result = await asyncio.to_thread(runner.verify, body.email)
            repository.save(result)
            return result
        finally:
            single_slots.release()

    @app.get("/api/results", response_model=list[VerificationResult], dependencies=protected)
    def results(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                status: Status | None = None, job_id: str | None = None):
        return repository.results(limit, offset, status, job_id)

    @app.get("/api/results/{result_id}", response_model=VerificationResult, dependencies=protected)
    def result_detail(result_id: str):
        result = repository.get(result_id)
        if result is None:
            raise HTTPException(404, "Result not found")
        return result

    @app.get("/api/summary", dependencies=protected)
    def summary():
        return repository.summary()

    @app.post("/api/jobs", status_code=202, dependencies=protected)
    def create_job(body: BulkRequest):
        if len(body.emails) > settings.max_bulk_rows or any(len(email) > 320 for email in body.emails):
            raise HTTPException(422, "Too many rows or an address exceeds 320 characters")
        try:
            return {"id": repository.create_job(body.emails, body.name)}
        except ValueError as error:
            raise HTTPException(429, str(error)) from error

    @app.post("/api/jobs/csv", status_code=202, dependencies=protected)
    async def upload_csv(file: UploadFile, column_index: int | None = Form(default=None)):
        try:
            content = await file.read(settings.max_upload_bytes + 1)
            if len(content) > settings.max_upload_bytes:
                raise HTTPException(413, "CSV exceeds upload size limit")
            emails = parse_csv(content, settings.max_bulk_rows, column_index)
            return {"id": repository.create_job(emails, file.filename or "CSV upload")}
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        finally:
            await file.close()

    @app.post("/api/csv/preview", dependencies=protected)
    async def csv_preview(file: UploadFile):
        try:
            content = await file.read(settings.max_upload_bytes + 1)
            if len(content) > settings.max_upload_bytes:
                raise HTTPException(413, "CSV exceeds upload size limit")
            return preview_csv(content, settings.max_bulk_rows)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        finally:
            await file.close()

    @app.get("/api/jobs", dependencies=protected)
    def jobs():
        return repository.jobs()

    @app.get("/api/jobs/{job_id}", dependencies=protected)
    def job_detail(job_id: str):
        matches = repository.jobs(job_id)
        if not matches:
            raise HTTPException(404, "Job not found")
        return {**matches[0], "errors": repository.job_errors(job_id)}

    @app.get("/api/jobs/{job_id}/items", dependencies=protected)
    def job_rows(job_id: str):
        if not repository.jobs(job_id):
            raise HTTPException(404, "Job not found")
        return repository.job_items(job_id)

    @app.post("/api/jobs/{job_id}/retry", status_code=202, dependencies=protected)
    def retry_job(job_id: str):
        emails = repository.retry_emails(job_id)
        if not emails:
            raise HTTPException(409, "No temporary or failed rows are available to retry")
        try:
            return {"id": repository.create_job(emails, "Retry " + job_id[:8])}
        except ValueError as error:
            raise HTTPException(429, str(error)) from error

    @app.post("/api/results/{result_id}/retry", response_model=VerificationResult, dependencies=protected)
    async def retry_result(result_id: str):
        previous = repository.get(result_id)
        if previous is None:
            raise HTTPException(404, "Result not found")
        if not previous.temporary_error:
            raise HTTPException(409, "Result is not marked as a temporary failure")
        return await verify(VerifyRequest(email=previous.email))

    @app.get("/api/export/{kind}", dependencies=protected)
    def export(kind: Literal["csv", "xlsx"], job_id: str | None = None, status: Status | None = None,
               offset: int = Query(0, ge=0), limit: int = Query(10000, ge=1, le=10000)):
        payload = export_results(repository.results(limit, offset, status, job_id), kind)
        mime = "text/csv" if kind == "csv" else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        return Response(payload, media_type=mime, headers={"Content-Disposition": f'attachment; filename="verification-results.{kind}"'})

    @app.get("/api/delivery/readiness", dependencies=protected)
    def delivery_readiness():
        return delivery.readiness()

    @app.post("/api/delivery", dependencies=protected)
    def send_delivery(body: DeliveryRequest):
        try:
            return delivery.send(body.result_id, body.request_id, body.authorized)
        except PermissionError as error:
            raise HTTPException(403, str(error)) from error
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.get("/api/delivery/{test_id}", dependencies=protected)
    def delivery_detail(test_id: str):
        test = repository.get_delivery(test_id)
        if test is None:
            raise HTTPException(404, "Delivery test not found")
        return test

    @app.get("/api/results/{result_id}/delivery", dependencies=protected)
    def result_delivery_tests(result_id: str):
        return repository.deliveries(result_id)

    @app.post("/api/delivery/{test_id}/dsn", dependencies=protected)
    async def upload_dsn(test_id: str, file: UploadFile):
        try:
            raw = await file.read(1_000_001)
            return await asyncio.to_thread(bounces.process, test_id, raw)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        finally:
            await file.close()

    static = Path(__file__).parent / "static"
    if static.exists():
        app.mount("/static", StaticFiles(directory=static), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(static / "index.html")

    return app