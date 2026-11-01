from typing import Protocol

import dns.exception
import dns.resolver

from .models import DNSAnswer, MailRoute


class DNSLookup(Protocol):
    def lookup(self, name: str, record_type: str) -> DNSAnswer: ...


class DNSClient:
    def __init__(self, timeout: float = 4.0) -> None:
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        self.resolver.cache = dns.resolver.Cache()

    def lookup(self, name: str, record_type: str) -> DNSAnswer:
        transport = "udp"
        udp_error: str | None = None
        try:
            try:
                answer = self.resolver.resolve(name, record_type, search=False, raise_on_no_answer=False)
            except dns.exception.Timeout as error:
                transport, udp_error = "tcp", str(error)
                answer = self.resolver.resolve(name, record_type, search=False, raise_on_no_answer=False, tcp=True)
            return DNSAnswer(
                transport=transport, udp_error=udp_error,
                name=name, record_type=record_type,
                outcome="ok" if answer.rrset is not None else "no_answer",
                records=[record.to_text() for record in answer],
                ttl=answer.rrset.ttl if answer.rrset is not None else None,
            )
        except dns.resolver.NXDOMAIN as error:
            return DNSAnswer(name=name, record_type=record_type, outcome="nxdomain", error=str(error),
                             transport=transport, udp_error=udp_error)
        except (dns.exception.DNSException, OSError) as error:
            return DNSAnswer(name=name, record_type=record_type, outcome="temporary", error=str(error),
                             transport=transport, udp_error=udp_error)


class DNSValidator:
    def __init__(self, client: DNSLookup) -> None:
        self.client = client

    def validate(self, domain: str) -> DNSAnswer:
        return self.client.lookup(domain, "SOA")


class MXResolver:
    def __init__(self, client: DNSLookup) -> None:
        self.client = client

    def resolve(self, domain: str) -> MailRoute:
        answer = self.client.lookup(domain, "MX")
        route = MailRoute(observations=[answer])
        if answer.outcome == "temporary":
            route.temporary = True
        elif answer.outcome == "nxdomain":
            route.unavailable = True
        elif answer.records:
            try:
                records = sorted((int(record.split()[0]), record.split()[1]) for record in answer.records)
                if any(host == "." for _, host in records):
                    route.unavailable = len(records) == 1 and records[0][0] == 0
                    route.temporary = not route.unavailable
                else:
                    route.hosts = list(dict.fromkeys(host.rstrip(".") for _, host in records))
            except (ValueError, IndexError):
                route.temporary = True
        else:
            addresses = [self.client.lookup(domain, kind) for kind in ("A", "AAAA")]
            route.observations.extend(addresses)
            if any(answer.records for answer in addresses):
                route.hosts = [domain]
                route.implicit = True
            elif any(answer.outcome == "temporary" for answer in addresses):
                route.temporary = True
            else:
                route.unavailable = True
        return route