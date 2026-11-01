import hashlib
import smtplib
import ssl
import threading
import time
from _thread import RLock
from datetime import UTC, datetime
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser, Parser
from email.utils import format_datetime
from typing import Any
from uuid import UUID

from .config import Settings
from .dns_checks import DNSLookup
from .repository import VerificationRepository


class DeliveryTestService:
    def __init__(self, settings: Settings, dns: DNSLookup, repository: VerificationRepository) -> None:
        self.settings = settings
        self.dns = dns
        self.repository = repository
        self.lock = threading.RLock()
        self.last_send = 0.0

    def readiness(self) -> dict[str, Any]:
        settings = self.settings
        if not settings.delivery_enabled:
            return {"ready": False, "reason": "Authorized delivery testing is disabled", "dns": []}
        lookups = [self.dns.lookup(settings.checker_domain, "TXT"),
                   self.dns.lookup("_dmarc." + settings.checker_domain, "TXT"),
                   self.dns.lookup(settings.dkim_selector + "._domainkey." + settings.checker_domain, "TXT")]
        records = [[record.replace('" "', '').strip('"') for record in answer.records] for answer in lookups]
        spf = [value for value in records[0] if value.lower().startswith("v=spf1 ")]
        dmarc = [value for value in records[1] if value.lower().startswith("v=dmarc1;")]
        dkim = [value for value in records[2] if "p=" in value and value.split("p=", 1)[1].split(";", 1)[0].strip()]
        ready = len(spf) == 1 and len(dmarc) == 1 and bool(dkim)
        return {"ready": ready, "reason": "DNS records present; relay signing and alignment require operator validation" if ready
                else "SPF, DMARC or a nonempty DKIM public key is missing or ambiguous",
                "dns": [answer.model_dump() for answer in lookups]}

    def send(self, result_id: str, request_id: UUID, authorized: bool) -> dict[str, Any]:
        with self.lock:
            existing = self.repository.get_delivery(str(request_id))
            if existing:
                if existing["result_id"] != result_id:
                    raise ValueError("Idempotency key belongs to another result")
                return existing
            if not self.settings.delivery_enabled or not authorized:
                raise PermissionError("Delivery testing must be enabled and explicitly authorized")
            result = self.repository.get(result_id)
            if result is None or not result.syntax_valid or not result.normalized_email:
                raise ValueError("A syntactically valid verification result is required")
            recipient = result.normalized_email
            if recipient not in self.settings.authorized_recipients:
                raise PermissionError("Recipient is not on the operator's authorized-recipient allowlist")
            readiness = self.readiness()
            if not readiness["ready"]:
                raise ValueError(readiness["reason"])
            if time.monotonic() - self.last_send < 60:
                raise ValueError("Delivery tests are limited to one per minute")
            test: dict[str, Any] = {
                "id": str(request_id), "result_id": result_id, "recipient": recipient,
                "message_id": f"<{request_id}@{self.settings.checker_domain}>",
                "created_at": datetime.now(UTC).isoformat(), "state": "unresolved",
                "delivery_accepted": None, "events": [], "dns": readiness["dns"],
                "limitation": "Relay acceptance and reported DSNs do not prove inbox placement; no bounce is not delivery proof",
            }
            self.repository.save_delivery(test)
            self.last_send = time.monotonic()
            message = EmailMessage()
            message["From"] = f"Mail Signal authorized test <{self.settings.delivery_sender}>"
            message["To"] = recipient
            message["Reply-To"] = self.settings.delivery_sender
            message["Date"] = format_datetime(datetime.now(UTC))
            message["Message-ID"] = test["message_id"]
            message["Subject"] = "Authorized email delivery test"
            message["Auto-Submitted"] = "auto-generated"
            message.set_content(
                "This is an authorized email delivery test from Mail Signal.\n\n"
                "This address is on our controlled or explicitly authorized testing list. "
                "This plain-text message contains no tracking pixels or covert tracking.\n\n"
                f"Test reference: {request_id}\n"
                f"Questions or authorization withdrawal: {self.settings.delivery_sender}\n"
            )
            try:
                with smtplib.SMTP(self.settings.delivery_host, self.settings.delivery_port,
                                  local_hostname=self.settings.checker_domain, timeout=15) as client:
                    client.ehlo()
                    client.starttls(context=ssl.create_default_context())
                    client.ehlo()
                    if self.settings.delivery_username:
                        client.login(self.settings.delivery_username, self.settings.delivery_password)
                    mail_options = [f"ENVID={request_id}", "RET=HDRS"] if client.has_extn("dsn") else []
                    rcpt_options = ["NOTIFY=SUCCESS,FAILURE,DELAY"] if client.has_extn("dsn") else []
                    refused = client.send_message(message, from_addr=self.settings.delivery_sender,
                                                  to_addrs=[recipient], mail_options=mail_options, rcpt_options=rcpt_options)
                    test["delivery_accepted"] = not bool(refused)
                    test["state"] = "relay_accepted" if not refused else "submission_rejected"
                    if refused:
                        test["error"] = str(refused)
            except (OSError, smtplib.SMTPException) as error:
                test["error"] = f"{type(error).__name__}: {error}"[:2000]
                if isinstance(error, (smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused, smtplib.SMTPDataError)):
                    test["state"], test["delivery_accepted"] = "submission_rejected", False
            self.repository.save_delivery(test)
            return test


class BounceProcessor:
    def __init__(self, repository: VerificationRepository, lock: RLock | None = None) -> None:
        self.repository = repository
        self.lock = lock or threading.RLock()

    def parse(self, raw: bytes) -> tuple[set[str], list[Message]]:
        if len(raw) > 1_000_000:
            raise ValueError("DSN exceeds 1 MB")
        message = BytesParser(policy=policy.default).parsebytes(raw)
        identifiers: set[str] = set()
        reports: list[Message] = []
        for part in message.walk():
            if part.get_content_type() == "message/delivery-status":
                payload = part.get_payload()
                if isinstance(payload, list):
                    for block in payload:
                        identifier = block.get("Original-Envelope-Id")
                        if identifier:
                            identifiers.add(str(identifier).strip())
                        if block.get("Final-Recipient"):
                            reports.append(block)
            elif part.get_content_type() == "message/rfc822":
                for original in part.get_payload() if isinstance(part.get_payload(), list) else []:
                    if original.get("Message-ID"):
                        identifiers.add(str(original["Message-ID"]).strip())
            elif part.get_content_type() == "text/rfc822-headers":
                headers = Parser(policy=policy.default).parsestr(str(part.get_content()))
                if headers.get("Message-ID"):
                    identifiers.add(str(headers["Message-ID"]).strip())
        return identifiers, reports

    def process(self, test_id: str, raw: bytes, source: str = "uploaded_dsn") -> dict[str, Any]:
        with self.lock:
            test = self.repository.get_delivery(test_id)
            if test is None:
                raise ValueError("Delivery test not found")
            identifiers, reports = self.parse(raw)
            if not {test["id"], test["message_id"]}.intersection(identifiers):
                raise ValueError("DSN does not correlate with the test envelope or Message-ID")
            digest = hashlib.sha256(raw).hexdigest()
            if any(event.get("digest") == digest for event in test["events"]):
                return test
            matched = False
            for report in reports:
                recipients = [str(report.get(header, "")).split(";", 1)[-1].strip()
                              for header in ("Original-Recipient", "Final-Recipient")]
                if test["recipient"] not in recipients:
                    continue
                action, status = str(report.get("Action", "")).lower(), str(report.get("Status", ""))
                if (action == "failed" and not status.startswith("5.")) or (action == "delayed" and not status.startswith("4.")):
                    continue
                if action not in ("failed", "delayed", "delivered", "relayed", "expanded"):
                    continue
                if action in ("delivered", "relayed", "expanded") and not status.startswith("2."):
                    continue
                matched = True
                test["events"].append({"digest": digest, "action": action, "status": status,
                                       "source": source, "at": datetime.now(UTC).isoformat(),
                                       "raw_headers": dict(report.items())})
            if not matched:
                raise ValueError("No consistent recipient-specific delivery-status block found")
            actions = {event["action"] for event in test["events"]}
            test["state"] = "reported_bounce" if "failed" in actions else "reported_delivery" if "delivered" in actions else "unresolved"
            self.repository.save_delivery(test)
            return test