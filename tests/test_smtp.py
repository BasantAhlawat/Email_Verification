import smtplib
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError
from test_foundation import FakeDNS

from email_intelligence.config import Settings
from email_intelligence.dns_checks import DNSClient
from email_intelligence.models import SMTPProbe, Status
from email_intelligence.orchestrator import VerificationOrchestrator
from email_intelligence.smtp_checks import CatchAllDetector, PinnedSMTP, PublicAddressPolicy, SMTPVerifier


def settings() -> Settings:
    return Settings(smtp_enabled=True, smtp_sender="check@checker.com", smtp_ehlo="checker.com", smtp_retries=0)


def test_auto_identity_setting() -> None:
    config = Settings(smtp_enabled=True, smtp_sender="check@checker.com", smtp_ehlo=" AUTO ")
    assert config.smtp_ehlo == "auto"
    with pytest.raises(ValidationError):
        Settings(smtp_enabled=True, smtp_sender="check@checker.com", smtp_ehlo="bad\r\nEHLO other.com")


@pytest.mark.parametrize("address,expected", [("192.168.1.25", "[192.168.1.25]"),
                                            ("2001:db8::1", "[IPv6:2001:db8::1]")])
def test_auto_identity_uses_connected_socket(address: str, expected: str) -> None:
    from unittest.mock import patch

    connection = MagicMock()
    connection.getsockname.return_value = (address, 12345)
    with patch("email_intelligence.smtp_checks.socket.create_connection", return_value=connection):
        client = PinnedSMTP("", "93.184.216.34", 25, 5, "auto")
        client._get_socket("mx.shop.com", 25, 5)
    assert client.local_hostname == expected


def verifier(client: MagicMock) -> SMTPVerifier:
    policy = MagicMock()
    policy.resolve.return_value = ["93.184.216.34"]
    instance = SMTPVerifier(settings(), policy, MagicMock(return_value=client))
    instance.limiter = MagicMock()
    return instance


def smtp_client(reply: tuple[int, bytes]) -> MagicMock:
    client = MagicMock(spec=smtplib.SMTP)
    client.local_hostname = "checker.com"
    client.ehlo.return_value = (250, b"hello")
    client.has_extn.return_value = False
    client.mail.return_value = (250, b"sender ok")
    client.rcpt.return_value = reply
    return client


@pytest.mark.parametrize("code,outcome,temporary", [(250, "accepted", False), (251, "accepted", False),
    (550, "rejected", False), (551, "rejected", False), (553, "rejected", False),
    (450, "unknown", True), (421, "unknown", True), (252, "unknown", False)])
def test_smtp_responses_and_no_data(code: int, outcome: str, temporary: bool) -> None:
    client = smtp_client((code, b"response"))
    result = verifier(client).probe("shop.com", "mx.shop.com", "john@shop.com")
    assert result.outcome == outcome and result.temporary == temporary
    client.data.assert_not_called()
    client.quit.assert_called_once()
    client.close.assert_called_once()


@pytest.mark.parametrize("error", [TimeoutError("timeout"), ConnectionRefusedError("refused"), smtplib.SMTPServerDisconnected("closed")])
def test_cleanup_on_failure(error: Exception) -> None:
    client = smtp_client((250, b"ok"))
    client.rcpt.side_effect = error
    result = verifier(client).probe("shop.com", "mx.shop.com", "john@shop.com")
    assert result.outcome == "unknown" and result.stage == "rcpt" and result.code is None
    client.close.assert_called_once()


def test_sender_rejection_not_recipient_rejection() -> None:
    client = smtp_client((250, b"ok"))
    client.mail.return_value = (550, b"5.1.1 sender rejected")
    result = verifier(client).probe("shop.com", "mx.shop.com", "john@shop.com")
    assert result.stage == "mail" and result.outcome == "unknown"
    client.rcpt.assert_not_called()


def test_smtputf8_unsupported() -> None:
    client = smtp_client((250, b"ok"))
    result = verifier(client).probe("shop.com", "mx.shop.com", "用户@shop.com")
    assert "SMTPUTF8" in result.response
    client.mail.assert_not_called()


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:127.0.0.1", "224.0.0.1"])
def test_private_network_blocked(address: str) -> None:
    with pytest.raises(PermissionError):
        PublicAddressPolicy(FakeDNS({"A": ("ok", [address])})).resolve("mx.shop.com")


@pytest.mark.parametrize("target,random,status", [
    ((250, None), (550, "5.1.1"), Status.VALID),
    ((250, None), (250, None), Status.CATCH_ALL),
    ((550, "5.1.1"), (250, None), Status.INVALID),
    ((550, "5.7.1"), (250, None), Status.UNKNOWN),
    ((450, "4.7.1"), (250, None), Status.UNKNOWN),
    ((250, None), (550, "5.7.1"), Status.UNKNOWN),
    ((250, None), (450, "4.2.0"), Status.UNKNOWN),
])
def test_classification(target: tuple[int, str | None], random: tuple[int, str | None], status: Status) -> None:
    def probe(value: tuple[int, str | None]) -> SMTPProbe:
        code, enhanced = value
        return SMTPProbe(host="mx.shop.com", recipient="john@shop.com", stage="rcpt", code=code,
                         enhanced_status=enhanced, temporary=400 <= code < 500,
                         outcome="accepted" if code == 250 else "rejected" if code == 550 else "unknown")
    smtp = MagicMock()
    smtp.probe.return_value = probe(target)
    catch = MagicMock()
    catch.check.return_value = probe(random)
    engine = VerificationOrchestrator(settings(), FakeDNS({"MX": ("ok", ["10 mx.shop.com."])}), smtp, catch)
    result = engine.verify("john@shop.com")
    assert result.status == status
    assert not result.delivery_test_attempted


def test_random_probe_cached() -> None:
    smtp = MagicMock()
    smtp.probe.return_value = SMTPProbe(host="mx.shop.com", recipient="random@shop.com", outcome="accepted")
    detector = CatchAllDetector(smtp)
    detector.check("shop.com", "mx.shop.com")
    detector.check("shop.com", "mx.shop.com")
    smtp.probe.assert_called_once()
    assert smtp.probe.call_args.args[2].endswith("@shop.com")


def test_disabled_smtp_does_not_connect() -> None:
    factory = MagicMock()
    smtp = SMTPVerifier(Settings(), PublicAddressPolicy(DNSClient()), factory)
    assert smtp.probe("shop.com", "mx.shop.com", "john@shop.com").outcome == "unknown"
    factory.assert_not_called()