import re

PERSONAL_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "icloud.com", "mail.com", "protonmail.com", "zoho.com", "yandex.com",
}


def normalize_email(email: str) -> str:
    return email.strip().lower()


def extract_email_domain(email: str) -> str:
    return normalize_email(email).split("@")[-1]


def validate_personal_email(email: str) -> bool:
    domain = extract_email_domain(email)
    return domain in PERSONAL_EMAIL_DOMAINS


def validate_business_email(email: str) -> bool:
    domain = extract_email_domain(email)
    return domain not in PERSONAL_EMAIL_DOMAINS


def validate_password_policy(password: str) -> tuple[bool, list[str]]:
    from app.core.security import validate_password_policy as _validate
    return _validate(password)


def validate_password_confirmation(password: str, confirm_password: str) -> bool:
    return password == confirm_password
