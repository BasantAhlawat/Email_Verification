from email.message import EmailMessage
from pathlib import Path
from unittest.mock import MagicMock, patch
from uuid import uuid4

import pytest

from email_intelligence.config import Settings
from email_intelligence.delivery import BounceProcessor, DeliveryTestService
from email_intelligence.models import DNSAnswer, VerificationResult
from email_intelligence.repository import VerificationRepository


def fixture_service(tmp_path: Path):
    settings = Settings(delivery_enabled=True, delivery_sender="checks@checker.com", checker_domain="checker.com",
                        delivery_host="relay.checker.com", dkim_selector="mail", delivery_auth_confirmed=True,
                        authorized_recipients=["john@shop.com"])
    repository = VerificationRepository(tmp_path / "delivery.sqlite3")
    result = VerificationResult(email="john@shop.com", normalized_email="john@shop.com", syntax_valid=True)
    repository.save(result)
    dns = MagicMock()
    dns.lookup.side_effect = lambda name, kind: DNSAnswer(name=name, record_type=kind, outcome="ok", records=[
        '"v=DKIM1; p=publickey"' if "_domainkey" in name else '"v=DMARC1; p=none"' if "_dmarc" in name else '"v=spf1 -all"'])
    return DeliveryTestService(settings, dns, repository), result


def dsn(test: dict, action: str = "failed", status: str = "5.1.1", recipient: str = "john@shop.com") -> bytes:
    return (f"MIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=dsn\r\n\r\n"
            f"--dsn\r\nContent-Type: text/plain\r\n\r\nDelivery status\r\n"
            f"--dsn\r\nContent-Type: message/delivery-status\r\n\r\n"
            f"Reporting-MTA: dns; mx.shop.com\r\nOriginal-Envelope-Id: {test['id']}\r\n\r\n"
            f"Final-Recipient: rfc822; {recipient}\r\nAction: {action}\r\nStatus: {status}\r\n"
            f"Diagnostic-Code: smtp; 550 Mailbox not found\r\n\r\n--dsn--\r\n").encode()


def send_mocked(service, result):
    with patch("email_intelligence.delivery.smtplib.SMTP") as factory:
        factory.return_value.__enter__.return_value.send_message.return_value = {}
        return service.send(result.id, uuid4(), True)


def test_authorization_gates(tmp_path: Path) -> None:
    service, result = fixture_service(tmp_path)
    with pytest.raises(PermissionError):
        service.send(result.id, uuid4(), False)
    result.normalized_email = "stranger@shop.com"
    service.repository.save(result)
    with pytest.raises(PermissionError):
        service.send(result.id, uuid4(), True)


def test_send_once_and_no_inbox_claim(tmp_path: Path) -> None:
    service, result = fixture_service(tmp_path)
    request_id = uuid4()
    with patch("email_intelligence.delivery.smtplib.SMTP") as factory:
        client = factory.return_value.__enter__.return_value
        client.send_message.return_value = {}
        test = service.send(result.id, request_id, True)
        service.send(result.id, request_id, True)
        client.send_message.assert_called_once()
        message: EmailMessage = client.send_message.call_args.args[0]
        assert message.get_content_type() == "text/plain" and "authorized" in message.get_content()
    assert test["state"] == "relay_accepted"
    saved = service.repository.get(result.id)
    assert saved.delivery_accepted and saved.status == "UNKNOWN" and not saved.bounce_received


def test_timeout_remains_unresolved_and_not_resent(tmp_path: Path) -> None:
    service, result = fixture_service(tmp_path)
    request_id = uuid4()
    with patch("email_intelligence.delivery.smtplib.SMTP", side_effect=TimeoutError):
        test = service.send(result.id, request_id, True)
    assert test["state"] == "unresolved" and test["delivery_accepted"] is None
    assert service.send(result.id, request_id, True) == test


def test_bounce_correlation_deduplication_and_flags(tmp_path: Path) -> None:
    service, result = fixture_service(tmp_path)
    test = send_mocked(service, result)
    processor = BounceProcessor(service.repository)
    report = dsn(test)
    updated = processor.process(test["id"], report)
    assert updated["state"] == "reported_bounce"
    assert len(processor.process(test["id"], report)["events"]) == 1
    saved = service.repository.get(result.id)
    assert saved.bounce_received and saved.delivery_accepted and saved.status == "UNKNOWN"
    with pytest.raises(ValueError):
        processor.process(test["id"], dsn({"id": str(uuid4())}))
    with pytest.raises(ValueError):
        processor.process(test["id"], dsn(test, recipient="someone@shop.com"))


@pytest.mark.parametrize("action,status,state", [("delayed", "4.2.0", "unresolved"), ("delivered", "2.0.0", "reported_delivery")])
def test_reported_delivery_is_not_mailbox_verification(tmp_path: Path, action: str, status: str, state: str) -> None:
    service, result = fixture_service(tmp_path)
    test = send_mocked(service, result)
    assert BounceProcessor(service.repository).process(test["id"], dsn(test, action, status))["state"] == state
    assert service.repository.get(result.id).status == "UNKNOWN"