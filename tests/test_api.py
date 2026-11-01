import io
import time
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from openpyxl import load_workbook

from email_intelligence.api import create_app
from email_intelligence.config import Settings
from email_intelligence.exports import export_results, parse_csv
from email_intelligence.models import Status, VerificationResult
from email_intelligence.repository import VerificationRepository


def app_for(path: Path, **kwargs):
    engine = MagicMock()
    engine.verify.side_effect = lambda email: VerificationResult(email=email, reason="Mocked DNS timeout", temporary_error=True)
    return create_app(Settings(database=path / "test.sqlite3", **kwargs), engine)


def client_for(app):
    return TestClient(app, base_url="http://localhost", client=("127.0.0.1", 50000))


def test_single_persistence_export_and_retry(tmp_path: Path) -> None:
    with client_for(app_for(tmp_path)) as client:
        response = client.post("/api/verify", json={"email": "john@shop.com"})
        assert response.status_code == 200
        result = response.json()
        assert result["status"] == "UNKNOWN"
        assert client.get("/api/results/" + result["id"]).json()["email"] == "john@shop.com"
        assert client.get("/api/summary").json() == {"UNKNOWN": 1}
        assert client.post("/api/results/" + result["id"] + "/retry").status_code == 200
        assert b"john@shop.com" in client.get("/api/export/csv").content
        assert load_workbook(io.BytesIO(client.get("/api/export/xlsx").content)).active.max_row == 3


def test_bulk_csv_worker_and_retry(tmp_path: Path) -> None:
    with client_for(app_for(tmp_path)) as client:
        response = client.post("/api/jobs/csv", files={"file": ("leads.csv", b"email\njohn@shop.com\nsales@shop.com\n")})
        assert response.status_code == 202
        job_id = response.json()["id"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            job = client.get("/api/jobs/" + job_id).json()
            if job["completed"] == 2:
                break
            time.sleep(0.02)
        assert job["completed"] == 2
        assert len(client.get("/api/results", params={"job_id": job_id}).json()) == 2
        assert client.post(f"/api/jobs/{job_id}/retry").status_code == 202


def test_recover_interrupted_jobs(tmp_path: Path) -> None:
    repository = VerificationRepository(tmp_path / "resume.sqlite3")
    job_id = repository.create_job(["first@shop.com", "second@shop.com"], "Recovery")
    first = repository.claim()
    repository.complete(first["id"], VerificationResult(email=first["email"], status=Status.INVALID))
    second = repository.claim()
    restarted = VerificationRepository(repository.path)
    restarted.recover()
    assert restarted.claim()["id"] == second["id"]
    assert restarted.jobs(job_id)[0]["completed"] == 1


def test_request_security_and_limits(tmp_path: Path) -> None:
    with client_for(app_for(tmp_path, api_key="test-key", max_bulk_rows=2)) as client:
        assert client.get("/api/results").status_code == 401
        client.headers["X-API-Key"] = "test-key"
        assert client.get("/api/results").status_code == 200
        assert client.post("/api/verify", headers={"Origin": "https://foreign.com"}, json={"email": "a@shop.com"}).status_code == 403
        assert client.post("/api/jobs", json={"emails": ["a"] * 3}).status_code == 422
        assert client.post("/api/jobs/csv", files={"file": ("bad.csv", b"name\njohn\n")}).status_code == 422


def test_local_host_rebinding_protection(tmp_path: Path) -> None:
    with client_for(app_for(tmp_path)) as client:
        assert client.get("/api/results", headers={"host": "evil.com"}).status_code == 403


def test_formula_injection_and_all_signals_exported() -> None:
    result = VerificationResult(email="=HYPERLINK(1)", reason="\x00unsafe")
    workbook = load_workbook(io.BytesIO(export_results([result], "xlsx")))
    rows = list(workbook.active.values)
    assert rows[1][rows[0].index("email")].startswith("'=")
    assert "smtp_rejected" in rows[0] and "observations" in rows[0]
    assert parse_csv(b"email\na@shop.com\n", 2) == ["a@shop.com"]