import ipaddress
import re
import secrets
import smtplib
import socket
import ssl
import threading
import time
from collections.abc import Callable

from .config import Settings
from .dns_checks import DNSLookup
from .models import SMTPProbe


class PublicAddressPolicy:
    def __init__(self, dns: DNSLookup) -> None:
        self.dns = dns

    def resolve(self, host: str) -> list[str]:
        answers = [self.dns.lookup(host, kind) for kind in ("A", "AAAA")]
        addresses = [address for answer in answers for address in answer.records]
        if not addresses:
            raise OSError("MX address resolution unavailable")
        for address in addresses:
            parsed = ipaddress.ip_address(address)
            if not parsed.is_global or parsed.is_multicast or parsed.is_reserved:
                raise PermissionError("Non-public SMTP destination blocked")
            if isinstance(parsed, ipaddress.IPv6Address) and (parsed.ipv4_mapped or parsed.sixtofour or parsed.teredo):
                raise PermissionError("IPv6 transition SMTP destination blocked")
        return addresses


class PinnedSMTP(smtplib.SMTP):
    def __init__(self, host: str, address: str, port: int, timeout: float, local_hostname: str) -> None:
        self.address = address
        self.auto_identity = local_hostname == "auto"
        try:
            super().__init__(host, port, local_hostname="[127.0.0.1]" if self.auto_identity else local_hostname,
                             timeout=timeout)
        except BaseException:
            self.close()
            raise

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        connection = socket.create_connection((self.address, port), timeout, self.source_address)
        if self.auto_identity:
            try:
                local_address = ipaddress.ip_address(connection.getsockname()[0].split("%", 1)[0])
                self.local_hostname = (f"[IPv6:{local_address}]" if local_address.version == 6
                                       else f"[{local_address}]")
            except BaseException:
                connection.close()
                raise
        return connection


class DomainRateLimiter:
    def __init__(self, interval: float) -> None:
        self.interval = interval
        self.lock = threading.Lock()
        self.next_allowed: dict[str, float] = {}

    def wait(self, domain: str) -> None:
        with self.lock:
            now = time.monotonic()
            self.next_allowed = {key: value for key, value in self.next_allowed.items() if value > now}
            scheduled = max(now, self.next_allowed.get(domain, now))
            self.next_allowed[domain] = scheduled + self.interval
        delay = scheduled - now
        if delay > 0:
            time.sleep(delay)


def recipient_rejection(probe: SMTPProbe) -> bool:
    return (probe.stage == "rcpt" and probe.code in (550, 551, 553)
            and probe.enhanced_status in ("5.1.1", "5.1.3"))


class SMTPVerifier:
    def __init__(self, settings: Settings, policy: PublicAddressPolicy,
                 factory: Callable[..., smtplib.SMTP] = PinnedSMTP) -> None:
        self.settings = settings
        self.policy = policy
        self.factory = factory
        self.limiter = DomainRateLimiter(settings.domain_interval)
        self.slots = threading.BoundedSemaphore(settings.concurrency)

    def probe(self, domain: str, host: str, recipient: str) -> SMTPProbe:
        if not self.settings.smtp_enabled:
            return SMTPProbe(host=host, recipient=recipient, response="SMTP probing disabled")
        with self.slots:
            for attempt in range(self.settings.smtp_retries + 1):
                self.limiter.wait(domain)
                result = self._attempt(host, recipient)
                result.transcript.append({"attempt": attempt + 1})
                if not result.temporary or attempt == self.settings.smtp_retries:
                    return result
                time.sleep(2 ** attempt)
        raise RuntimeError("Unreachable retry state")

    def _attempt(self, host: str, recipient: str) -> SMTPProbe:
        result = SMTPProbe(host=host, recipient=recipient)
        client: smtplib.SMTP | None = None

        def begin(stage: str) -> None:
            result.stage, result.code, result.enhanced_status = stage, None, None
            result.response = ""

        def capture(stage: str, reply: tuple[int, bytes]) -> int:
            code, message = reply
            result.stage, result.code = stage, code
            result.response = message.decode("utf-8", errors="replace")[:4096]
            match = re.search(r"\b([245]\.\d{1,3}\.\d{1,3})\b", result.response)
            result.enhanced_status = match.group(1) if match else None
            result.transcript.append({"stage": stage, "code": code, "response": result.response})
            result.temporary = 400 <= code < 500
            return code

        try:
            addresses = self.policy.resolve(host)
            result.transcript.append({"stage": "dns", "host": host, "addresses": addresses})
            client = self.factory(host, addresses[0], 25, self.settings.smtp_timeout, self.settings.smtp_ehlo)
            result.transcript.append({"stage": "connect", "code": 220, "ehlo_identity": client.local_hostname})
            begin("ehlo")
            if capture("ehlo", client.ehlo()) != 250:
                return result
            if client.has_extn("starttls"):
                begin("starttls")
                if capture("starttls", client.starttls(context=ssl.create_default_context())) != 220:
                    return result
                begin("ehlo")
                if capture("ehlo", client.ehlo()) != 250:
                    return result
            international = not (recipient + self.settings.smtp_sender).isascii()
            if international and not client.has_extn("smtputf8"):
                result.response = "Server does not advertise SMTPUTF8"
                return result
            options = ["SMTPUTF8"] if international else []
            begin("mail")
            if capture("mail", client.mail(self.settings.smtp_sender, options=options)) != 250:
                return result
            begin("rcpt")
            code = capture("rcpt", client.rcpt(recipient))
            if code in (250, 251):
                result.outcome = "accepted"
            elif code in (550, 551, 553):
                result.outcome = "rejected"
        except PermissionError as error:
            result.response = str(error)
        except smtplib.SMTPResponseException as error:
            capture(result.stage, (error.smtp_code, error.smtp_error))
        except (OSError, smtplib.SMTPException, ValueError) as error:
            result.temporary = isinstance(error, (TimeoutError, ConnectionError, smtplib.SMTPServerDisconnected))
            result.response = f"{type(error).__name__}: {error}"[:4096]
        finally:
            if client is not None:
                try:
                    client.quit()
                except (OSError, smtplib.SMTPException):
                    pass
                finally:
                    client.close()
        return result


class CatchAllDetector:
    def __init__(self, smtp: SMTPVerifier, ttl: float = 900) -> None:
        self.smtp = smtp
        self.ttl = ttl
        self.lock = threading.Lock()
        self.domain_locks = [threading.Lock() for _ in range(64)]
        self.cache: dict[tuple[str, str], tuple[float, SMTPProbe]] = {}

    def check(self, domain: str, host: str) -> SMTPProbe:
        key = (domain, host)
        with self.domain_locks[hash(key) % len(self.domain_locks)]:
            with self.lock:
                now = time.monotonic()
                self.cache = {key: value for key, value in self.cache.items() if value[0] > now}
                cached = self.cache.get(key)
                if cached:
                    return cached[1].model_copy(deep=True)
            recipient = f"ev-check-{secrets.token_hex(16)}@{domain}"
            probe = self.smtp.probe(domain, host, recipient)
            with self.lock:
                self.cache[key] = (time.monotonic() + self.ttl, probe)
            return probe.model_copy(deep=True)