from email_validator import ValidatedEmail, validate_email


class SyntaxValidator:
    def validate(self, address: str) -> ValidatedEmail:
        return validate_email(
            address.strip(), check_deliverability=False, allow_smtputf8=True,
            allow_quoted_local=True, allow_domain_literal=False,
        )


class EmailNormalizer:
    def normalize(self, validated: ValidatedEmail) -> str:
        return f"{validated.local_part}@{validated.ascii_domain}"