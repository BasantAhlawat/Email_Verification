import asyncio
import imaplib
import logging
import re

from .config import Settings
from .delivery import BounceProcessor
from .repository import VerificationRepository

logger = logging.getLogger("email_intelligence")


class BounceMonitor:
    def __init__(self, settings: Settings, repository: VerificationRepository, processor: BounceProcessor) -> None:
        self.settings = settings
        self.repository = repository
        self.processor = processor
        self.stop_event = asyncio.Event()
        self.task: asyncio.Task[None] | None = None

    def poll(self) -> None:
        settings = self.settings
        with imaplib.IMAP4_SSL(settings.imap_host, settings.imap_port, timeout=15) as mailbox:
            mailbox.login(settings.imap_username, settings.imap_password)
            status, _ = mailbox.select(settings.imap_mailbox, readonly=True)
            if status != "OK":
                raise ValueError("Monitored IMAP mailbox could not be selected")
            validity = mailbox.response("UIDVALIDITY")[1][0]
            if not validity:
                raise ValueError("IMAP server did not provide UIDVALIDITY")
            key = f"{settings.imap_host}/{settings.imap_username}/{settings.imap_mailbox}/{validity.decode()}"
            cursor = self.repository.monitor_cursor(key)
            status, messages = mailbox.uid("search", None, "UID", f"{cursor + 1}:*")
            if status != "OK":
                raise ValueError("IMAP UID search failed")
            identifiers = [value for value in messages[0].split() if int(value) > cursor][:25]
            for identifier in identifiers:
                status, metadata = mailbox.uid("fetch", identifier, "(RFC822.SIZE)")
                combined = b" ".join(value for value in metadata if isinstance(value, bytes))
                size = re.search(rb"RFC822.SIZE (\d+)", combined)
                if status != "OK" or not size:
                    raise ValueError("IMAP message size unavailable")
                if int(size.group(1)) <= 1_000_000:
                    status, response = mailbox.uid("fetch", identifier, "(BODY.PEEK[])")
                    if status != "OK":
                        raise ValueError("IMAP message retrieval failed")
                    raw = next((part[1] for part in response if isinstance(part, tuple)), None)
                    if raw is None:
                        raise ValueError("IMAP message payload missing")
                    tokens, _ = self.processor.parse(raw)
                    for token in tokens:
                        test = self.repository.find_delivery(token)
                        if test:
                            try:
                                self.processor.process(test["id"], raw, "imap_dsn")
                            except ValueError:
                                logger.warning('{"event":"dsn_correlation_rejected"}')
                            break
                self.repository.save_cursor(key, int(identifier))

    async def start(self) -> None:
        if self.settings.delivery_enabled and self.settings.imap_host:
            self.task = asyncio.create_task(self.run())

    async def stop(self) -> None:
        self.stop_event.set()
        if self.task:
            await self.task

    async def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                await asyncio.to_thread(self.poll)
            except Exception:
                logger.exception('{"event":"bounce_monitor_error"}')
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=self.settings.imap_poll_interval)
            except TimeoutError:
                pass