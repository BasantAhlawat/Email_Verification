from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class Status(StrEnum):
    VALID = "VALID"
    INVALID = "INVALID"
    CATCH_ALL = "CATCH_ALL"
    UNKNOWN = "UNKNOWN"
    DISPOSABLE = "DISPOSABLE"


class Observation(BaseModel):
    stage: str
    outcome: str
    details: dict[str, Any] = Field(default_factory=dict)
    at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class VerificationResult(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid4()))
    email: str
    normalized_email: str | None = None
    status: Status = Status.UNKNOWN
    syntax_valid: bool = False
    domain_exists: bool | None = None
    mx_found: bool | None = None
    implicit_mx: bool = False
    smtp_accepted: bool | None = None
    smtp_rejected: bool | None = None
    catch_all_detected: bool | None = None
    role_based: bool = False
    free_provider: bool = False
    disposable: bool = False
    temporary_error: bool = False
    delivery_test_attempted: bool = False
    delivery_accepted: bool | None = None
    bounce_received: bool = False
    confidence: str = "LOW"
    reason: str = "Evidence unavailable"
    observations: list[Observation] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DNSAnswer(BaseModel):
    transport: str = "udp"
    udp_error: str | None = None
    name: str
    record_type: str
    outcome: str
    records: list[str] = Field(default_factory=list)
    ttl: int | None = None
    error: str | None = None


class MailRoute(BaseModel):
    hosts: list[str] = Field(default_factory=list)
    implicit: bool = False
    temporary: bool = False
    unavailable: bool = False
    observations: list[DNSAnswer] = Field(default_factory=list)


class SMTPProbe(BaseModel):
    host: str
    recipient: str
    outcome: str = "unknown"
    stage: str = "connect"
    code: int | None = None
    response: str = ""
    enhanced_status: str | None = None
    temporary: bool = False
    transcript: list[dict[str, Any]] = Field(default_factory=list)