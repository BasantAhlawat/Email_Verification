from pathlib import Path

import pytest
from email_validator import EmailNotValidError

from email_intelligence.detectors import DisposableDomainDetector, RoleAddressDetector
from email_intelligence.dns_checks import DNSValidator, MXResolver
from email_intelligence.models import DNSAnswer
from email_intelligence.syntax import EmailNormalizer, SyntaxValidator


class FakeDNS:
    def __init__(self, answers: dict[str, tuple[str, list[str]]]) -> None:
        self.answers = answers

    def lookup(self, name: str, record_type: str) -> DNSAnswer:
        outcome, records = self.answers.get(record_type, ("no_answer", []))
        return DNSAnswer(name=name, record_type=record_type, outcome=outcome, records=records)


@pytest.mark.parametrize("address", ["plain", "a@@shop.com", "a b@shop.com", "a@", "a\r\n@shop.com"])
def test_invalid_syntax(address: str) -> None:
    with pytest.raises(EmailNotValidError):
        SyntaxValidator().validate(address)


@pytest.mark.parametrize("address", ["o'hara+sales@shop.com", '"first last"@shop.com', "用户@shop.com"])
def test_permitted_local_parts(address: str) -> None:
    assert SyntaxValidator().validate(address).local_part


def test_normalization_preserves_local_case_and_idn() -> None:
    validated = SyntaxValidator().validate("  John@bücher.de  ")
    assert EmailNormalizer().normalize(validated) == "John@xn--bcher-kva.de"


def test_domain_timeout_is_not_nonexistence() -> None:
    assert DNSValidator(FakeDNS({"SOA": ("temporary", [])})).validate("shop.com").outcome == "temporary"


def test_null_mx() -> None:
    assert MXResolver(FakeDNS({"MX": ("ok", ["0 ."])})).resolve("shop.com").unavailable


def test_mx_priority() -> None:
    route = MXResolver(FakeDNS({"MX": ("ok", ["20 backup.shop.com.", "10 mx.shop.com."])})).resolve("shop.com")
    assert route.hosts == ["mx.shop.com", "backup.shop.com"]


def test_implicit_mx() -> None:
    route = MXResolver(FakeDNS({"A": ("ok", ["93.184.216.34"])})).resolve("shop.com")
    assert route.implicit and route.hosts == ["shop.com"]


def test_fallback_timeout() -> None:
    route = MXResolver(FakeDNS({"AAAA": ("temporary", [])})).resolve("shop.com")
    assert route.temporary and not route.unavailable


def test_no_mail_route() -> None:
    assert MXResolver(FakeDNS({})).resolve("shop.com").unavailable


def test_classification_lists() -> None:
    path = Path("email_intelligence/data/providers.json")
    assert DisposableDomainDetector(path).contains("sub.mailinator.com")
    assert not DisposableDomainDetector(path).contains("notmailinator.com")
    assert RoleAddressDetector(path).detect("Sales+uk")