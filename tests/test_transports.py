import asyncio
import socket
import socketserver
import threading
from unittest.mock import MagicMock, patch

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest
from aiosmtpd.controller import Controller
from test_smtp import settings

from email_intelligence.dns_checks import DNSClient, DNSValidator, MXResolver
from email_intelligence.models import SMTPProbe
from email_intelligence.security import RequestSizeLimit
from email_intelligence.smtp_checks import PinnedSMTP, SMTPVerifier


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, udp_socket = self.request
        query = dns.message.from_wire(data)
        name = str(query.question[0].name)
        if name.startswith("timeout."):
            return
        response = dns.message.make_response(query)
        if name.startswith("missing."):
            response.set_rcode(dns.rcode.NXDOMAIN)
        elif query.question[0].rdtype == dns.rdatatype.MX:
            value = "0 ." if name.startswith("null.") else "10 mx.shop.com."
            response.answer.append(dns.rrset.from_text(name, 30, "IN", "MX", value))
        udp_socket.sendto(response.to_wire(), self.client_address)


def test_real_dns_wire_responses_and_cache() -> None:
    with socketserver.ThreadingUDPServer(("127.0.0.1", 0), DNSHandler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = DNSClient(timeout=0.15)
            client.resolver.nameservers = ["127.0.0.1"]
            client.resolver.port = server.server_address[1]
            assert MXResolver(client).resolve("shop.com").hosts == ["mx.shop.com"]
            assert client.lookup("shop.com", "MX").ttl == 30
            assert client.resolver.cache.hits() >= 1
            assert MXResolver(client).resolve("null.shop.com").unavailable
            assert DNSValidator(client).validate("missing.shop.com").outcome == "nxdomain"
            assert DNSValidator(client).validate("timeout.shop.com").outcome == "temporary"
        finally:
            server.shutdown()
            thread.join()


class SMTPHandler:
    def __init__(self) -> None:
        self.data_calls = 0
        self.recipients: list[str] = []
        self.identities: list[str] = []

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        self.recipients.append(address)
        self.identities.append(session.host_name)
        if address == "john@shop.com":
            envelope.rcpt_tos.append(address)
            return "250 2.1.5 Recipient accepted"
        return "550 5.1.1 No such user"

    async def handle_DATA(self, server, session, envelope):
        self.data_calls += 1
        return "250 accepted"


def test_dns_timeout_falls_back_to_tcp() -> None:
    client = DNSClient(timeout=0.15)
    answer = MagicMock()
    answer.rrset.ttl = 30
    record = MagicMock()
    record.to_text.return_value = "10 mx.shop.com."
    answer.__iter__.return_value = iter([record])
    with patch.object(client.resolver, "resolve", side_effect=[dns.exception.Timeout(), answer]) as resolve:
        result = client.lookup("shop.com", "MX")
    assert result.outcome == "ok" and result.records == ["10 mx.shop.com."]
    assert result.transport == "tcp" and result.udp_error is not None
    assert resolve.call_count == 2 and resolve.call_args.kwargs["tcp"] is True


@pytest.mark.parametrize("error,outcome,calls", [
    (dns.resolver.NXDOMAIN(), "nxdomain", 1),
    (dns.resolver.NoNameservers(), "temporary", 1),
    (dns.exception.Timeout(), "temporary", 2),
])
def test_dns_fallback_is_bounded(error: Exception, outcome: str, calls: int) -> None:
    client = DNSClient(timeout=0.15)
    with patch.object(client.resolver, "resolve", side_effect=error) as resolve:
        result = client.lookup("shop.com", "MX")
    assert result.outcome == outcome and resolve.call_count == calls


def test_real_smtp_handshake_rcpt_and_no_data() -> None:
    with socket.socket() as socket_probe:
        socket_probe.bind(("127.0.0.1", 0))
        port = socket_probe.getsockname()[1]
    handler = SMTPHandler()
    controller = Controller(handler, hostname="127.0.0.1", port=port)
    controller.start()
    try:
        policy = MagicMock()
        policy.resolve.return_value = ["127.0.0.1"]
        config = settings()
        config.smtp_ehlo = "auto"
        smtp = SMTPVerifier(config, policy,
                            lambda host, address, ignored_port, timeout, ehlo: PinnedSMTP(host, address, port, timeout, ehlo))
        smtp.limiter = MagicMock()
        assert smtp.probe("shop.com", "mx.shop.com", "john@shop.com").outcome == "accepted"
        rejected = smtp.probe("shop.com", "mx.shop.com", "random@shop.com")
        assert rejected.code == 550 and rejected.enhanced_status == "5.1.1"
        assert handler.data_calls == 0
        assert handler.recipients == ["john@shop.com", "random@shop.com"]
        assert handler.identities == ["[127.0.0.1]", "[127.0.0.1]"]
    finally:
        controller.stop()


def test_retry_bound_and_exponential_backoff() -> None:
    config = settings()
    config.smtp_retries = 2
    smtp = SMTPVerifier(config, MagicMock())
    smtp.limiter = MagicMock()
    with patch.object(smtp, "_attempt", return_value=SMTPProbe(host="mx.shop.com", recipient="john@shop.com", temporary=True)) as attempt:
        with patch("email_intelligence.smtp_checks.time.sleep") as sleep:
            smtp.probe("shop.com", "mx.shop.com", "john@shop.com")
    assert attempt.call_count == 3
    assert [call.args[0] for call in sleep.call_args_list] == [1, 2]


def test_chunked_upload_limit_without_content_length() -> None:
    async def run():
        sent = []
        async def downstream(scope, receive, send):
            pytest.fail("Oversized body reached application")
        async def receive():
            return {"type": "http.request", "body": b"a" * 20, "more_body": True}
        async def send(message):
            sent.append(message)
        await RequestSizeLimit(downstream, 30)({"type": "http", "method": "POST"}, receive, send)
        assert sent[0]["status"] == 413
    asyncio.run(run())