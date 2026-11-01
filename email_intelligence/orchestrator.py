import json
import logging

from email_validator import EmailNotValidError

from .config import Settings
from .detectors import DisposableDomainDetector, FreeEmailDetector, RoleAddressDetector
from .dns_checks import DNSLookup, DNSValidator, MXResolver
from .models import Observation, Status, VerificationResult
from .smtp_checks import CatchAllDetector, SMTPVerifier, recipient_rejection
from .syntax import EmailNormalizer, SyntaxValidator

logger = logging.getLogger("email_intelligence")


class VerificationOrchestrator:
    def __init__(self, settings: Settings, dns: DNSLookup, smtp: SMTPVerifier,
                 catch_all: CatchAllDetector) -> None:
        self.settings = settings
        self.dns = DNSValidator(dns)
        self.mx = MXResolver(dns)
        self.smtp = smtp
        self.catch_all = catch_all

    def verify(self, email: str) -> VerificationResult:
        result = self._verify(email)
        logger.info(json.dumps({"event": "verification_completed", "id": result.id,
                                "status": result.status, "temporary": result.temporary_error}))
        return result

    def _verify(self, email: str) -> VerificationResult:
        result = VerificationResult(email=email)
        try:
            validated = SyntaxValidator().validate(email)
        except EmailNotValidError as error:
            result.status, result.confidence, result.reason = Status.INVALID, "HIGH", str(error)
            result.observations.append(Observation(stage="syntax", outcome="invalid", details={"error": str(error)}))
            return result
        result.syntax_valid = True
        result.normalized_email = EmailNormalizer().normalize(validated)
        domain = str(validated.ascii_domain)
        result.observations.append(Observation(stage="syntax", outcome="valid", details={
            "normalized": result.normalized_email, "smtputf8": validated.smtputf8}))
        domain_answer = self.dns.validate(domain)
        result.observations.append(Observation(stage="domain", outcome=domain_answer.outcome,
                                               details=domain_answer.model_dump()))
        result.domain_exists = None if domain_answer.outcome == "temporary" else domain_answer.outcome != "nxdomain"
        route = self.mx.resolve(domain)
        result.observations.extend(Observation(stage="mx", outcome=answer.outcome, details=answer.model_dump())
                                   for answer in route.observations)
        result.mx_found = None if route.temporary else bool(route.hosts) and not route.implicit
        result.implicit_mx = route.implicit
        result.temporary_error = route.temporary or domain_answer.outcome == "temporary"
        result.disposable = DisposableDomainDetector(self.settings.provider_list).contains(domain)
        result.free_provider = FreeEmailDetector(self.settings.provider_list).contains(domain)
        result.role_based = RoleAddressDetector(self.settings.provider_list).detect(validated.local_part)
        if result.domain_exists is False or route.unavailable:
            result.status, result.confidence = Status.INVALID, "HIGH"
            result.reason = "Domain does not exist" if result.domain_exists is False else "Domain has no mail route or declares null MX"
            return result
        if result.disposable:
            result.status, result.confidence, result.reason = Status.DISPOSABLE, "HIGH", "Domain is on the configured disposable-provider list"
            return result
        if route.temporary or not route.hosts:
            result.reason = "Mail routing DNS lookup is temporarily unavailable"
            return result
        if not self.settings.smtp_enabled:
            result.reason = "Mail routing found; SMTP probing is disabled, so recipient existence is unknown"
            return result
        target = self.smtp.probe(domain, route.hosts[0], result.normalized_email)
        for host in route.hosts[1:3]:
            if target.stage != "connect" or not target.temporary:
                break
            result.observations.append(Observation(stage="smtp", outcome=target.outcome, details=target.model_dump()))
            target = self.smtp.probe(domain, host, result.normalized_email)
        result.observations.append(Observation(stage="smtp", outcome=target.outcome, details=target.model_dump()))
        result.smtp_accepted = target.outcome == "accepted" if target.stage == "rcpt" else None
        result.smtp_rejected = target.outcome == "rejected" if target.stage == "rcpt" else None
        result.temporary_error |= target.temporary
        if recipient_rejection(target):
            result.status, result.confidence, result.reason = Status.INVALID, "HIGH", "Server explicitly rejected the recipient with an address-specific status"
        elif target.outcome == "accepted":
            random_probe = self.catch_all.check(domain, target.host)
            result.observations.append(Observation(stage="catch_all", outcome=random_probe.outcome,
                                                   details=random_probe.model_dump()))
            result.temporary_error |= random_probe.temporary
            if random_probe.outcome == "accepted":
                result.status, result.catch_all_detected = Status.CATCH_ALL, True
                result.reason = "Server accepted the target and a random recipient; domain is potentially catch-all"
            elif recipient_rejection(random_probe):
                result.status, result.catch_all_detected, result.confidence = Status.VALID, False, "MEDIUM"
                result.reason = "Target SMTP-accepted while random recipient was explicitly rejected; strong evidence, not guaranteed delivery"
            else:
                result.reason = "Target SMTP-accepted but catch-all comparison is inconclusive"
        else:
            result.reason = "SMTP verification blocked, deferred or inconclusive: " + target.response
        return result