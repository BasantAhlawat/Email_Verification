from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .syntax import EmailNormalizer, SyntaxValidator


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="EV_", env_file=".env", extra="ignore")
    database: Path = Path("storage/verification.sqlite3")
    provider_list: Path = Path(__file__).parent / "data" / "providers.json"
    api_key: str = ""
    smtp_enabled: bool = False
    smtp_sender: str = ""
    smtp_ehlo: str = ""
    smtp_timeout: float = Field(default=8, ge=1, le=30)
    smtp_retries: int = Field(default=1, ge=0, le=2)
    domain_interval: float = Field(default=3, ge=1, le=60)
    concurrency: int = Field(default=4, ge=1, le=16)
    dns_timeout: float = Field(default=4, ge=1, le=15)
    max_bulk_rows: int = Field(default=2000, ge=1, le=10000)
    max_upload_bytes: int = Field(default=1_000_000, ge=1000, le=5_000_000)
    delivery_enabled: bool = False
    delivery_host: str = ""
    delivery_port: int = Field(default=587, ge=1, le=65535)
    delivery_username: str = ""
    delivery_password: str = ""
    delivery_sender: str = ""
    checker_domain: str = ""
    dkim_selector: str = ""
    delivery_auth_confirmed: bool = False
    authorized_recipients: list[str] = Field(default_factory=list)
    imap_host: str = ""
    imap_port: int = Field(default=993, ge=1, le=65535)
    imap_username: str = ""
    imap_password: str = ""
    imap_mailbox: str = "INBOX"
    imap_poll_interval: int = Field(default=60, ge=60, le=3600)

    @model_validator(mode="after")
    def identities(self) -> "Settings":
        if self.smtp_enabled:
            self.smtp_sender = EmailNormalizer().normalize(SyntaxValidator().validate(self.smtp_sender))
            if self.smtp_ehlo.strip().lower() == "auto":
                self.smtp_ehlo = "auto"
            else:
                identity = SyntaxValidator().validate("checker@" + self.smtp_ehlo)
                self.smtp_ehlo = str(identity.ascii_domain)
        if self.delivery_enabled:
            if not all((self.delivery_host, self.delivery_sender, self.checker_domain,
                        self.dkim_selector, self.delivery_auth_confirmed, self.authorized_recipients)):
                raise ValueError("Delivery requires sender, checker domain, DKIM selector, DNS confirmation and allowlist")
            sender = SyntaxValidator().validate(self.delivery_sender)
            if sender.ascii_domain != self.checker_domain or sender.smtputf8:
                raise ValueError("Delivery sender must be ASCII and belong to the checker domain")
            self.delivery_sender = EmailNormalizer().normalize(sender)
            self.authorized_recipients = [EmailNormalizer().normalize(SyntaxValidator().validate(address))
                                          for address in self.authorized_recipients]
        return self