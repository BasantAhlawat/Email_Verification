import asyncio
import logging
import threading

from .models import VerificationResult
from .orchestrator import VerificationOrchestrator
from .repository import VerificationRepository

logger = logging.getLogger("email_intelligence")


class JobRunner:
    def __init__(self, repository: VerificationRepository, engine: VerificationOrchestrator,
                 concurrency: int) -> None:
        self.repository = repository
        self.engine = engine
        self.concurrency = concurrency
        self.stop_event = asyncio.Event()
        self.slots = threading.BoundedSemaphore(concurrency)
        self.tasks: list[asyncio.Task[None]] = []

    def verify(self, email: str) -> VerificationResult:
        with self.slots:
            return self.engine.verify(email)

    async def start(self) -> None:
        self.repository.recover()
        self.tasks = [asyncio.create_task(self.worker()) for _ in range(self.concurrency)]

    async def stop(self) -> None:
        self.stop_event.set()
        await asyncio.gather(*self.tasks)

    async def worker(self) -> None:
        while not self.stop_event.is_set():
            item = await asyncio.to_thread(self.repository.claim)
            if not item:
                try:
                    await asyncio.wait_for(self.stop_event.wait(), timeout=0.5)
                except TimeoutError:
                    pass
                continue
            try:
                result = await asyncio.to_thread(self.verify, item["email"])
                await asyncio.to_thread(self.repository.complete, item["id"], result)
            except Exception as error:
                logger.exception('{"event":"job_item_failed","item_id":%s}', item["id"])
                await asyncio.to_thread(self.repository.fail, item["id"], f"{type(error).__name__}: {error}")