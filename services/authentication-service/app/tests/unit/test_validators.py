from app.core.validators import (
    validate_personal_email,
    validate_business_email,
    validate_password_confirmation,
)
from app.core.security import validate_password_policy


def test_personal_email_accepted():
    for email in [
        "user@gmail.com",
        "user@yahoo.com",
        "user@outlook.com",
        "user@hotmail.com",
        "user@icloud.com",
    ]:
        assert validate_personal_email(email) is True
        assert validate_business_email(email) is False


def test_personal_email_rejects_business():
    for email in ["admin@company.com", "hr@organization.org", "support@company.in"]:
        assert validate_personal_email(email) is False
        assert validate_business_email(email) is True


def test_business_email_accepted():
    for email in ["admin@company.com", "hr@organization.org", "support@company.in"]:
        assert validate_business_email(email) is True


def test_business_email_rejects_personal():
    for email in ["user@gmail.com", "user@yahoo.com", "user@outlook.com"]:
        assert validate_business_email(email) is False


def test_password_policy_accepts_strong_password():
    valid, errors = validate_password_policy("Str0ng@Pass")
    assert valid is True
    assert errors == []


def test_password_policy_rejects_weak_password():
    valid, errors = validate_password_policy("weak")
    assert valid is False
    assert len(errors) >= 1


def test_password_confirmation_matches():
    assert validate_password_confirmation("Str0ng@Pass", "Str0ng@Pass") is True


def test_password_confirmation_mismatch():
    assert validate_password_confirmation("Str0ng@Pass", "Different@123") is False
