import asyncio

import pytest

from app.core.config import settings
from app.core.security import hash_password, verify_password
from app.repositories.user_repository import user_repository
from app.repositories.otp_verification_repository import otp_verification_repository
from app.services.password_service import password_service
from app.services.otp_service import otp_service, RetryableOTPError
import app.services.password_service as password_service_module


def run(coro):
    return asyncio.run(coro)


class FakeResponse:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


@pytest.fixture()
def no_notification(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        return FakeResponse(201, {"status": "queued"})

    monkeypatch.setattr(password_service_module, "call_downstream", fake_call)


def _create_user(db, email="user@gmail.com"):
    user_repository.create(
        db,
        email=email,
        full_name="John Doe",
        password_hash=hash_password("Old@Pass123"),
        account_type="individual",
        role="individual_user",
        status="active",
        is_email_verified=True,
    )
    return email


def test_start_password_reset_persists_otp(db_session, no_notification):
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    assert response.message
    assert response.reset_token
    assert response.development_otp
    assert otp_token

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.reset_token, "password_reset"
    )
    assert record is not None
    assert record.status == "pending"


def test_start_password_reset_unknown_email_no_cookie(db_session, no_notification):
    response, otp_token = run(
        password_service.start_password_reset(db_session, "ghost@company.com")
    )
    assert otp_token is None
    assert "sent" in response.message


def test_development_otp_not_exposed_outside_console_mode(
    db_session, no_notification, monkeypatch
):
    monkeypatch.setattr(settings, "EMAIL_DELIVERY_MODE", "smtp")
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    assert response.reset_token
    assert response.development_otp is None
    assert otp_token


def test_development_otp_not_exposed_in_production(
    db_session, no_notification, monkeypatch
):
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "EMAIL_DELIVERY_MODE", "console")
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    assert response.reset_token
    assert response.development_otp is None
    assert otp_token


def test_password_reset_full_flow(db_session, no_notification):
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    payload = otp_service.decode_otp_token(otp_token)

    verify_result, verified_otp_token = password_service.verify_password_reset_otp(
        db_session, response.reset_token, response.development_otp, payload
    )
    assert verify_result["message"] == "OTP verified successfully"
    assert verify_result["verified_reset_token"] == response.reset_token

    verified_payload = otp_service.decode_otp_token(verified_otp_token)
    assert verified_payload["stage"] == "otp_verified"

    result, _ = password_service.complete_password_reset(
        db_session,
        response.reset_token,
        "New@Pass123",
        "New@Pass123",
        verified_payload,
    )
    assert result.message == "Password reset successfully"

    user = user_repository.get_by_email(db_session, email)
    assert verify_password("New@Pass123", user.password_hash) is True
    assert verify_password("Old@Pass123", user.password_hash) is False

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.reset_token, "password_reset"
    )
    assert record.status == "used"


def test_verify_wrong_otp_is_retryable(db_session, no_notification):
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    payload = otp_service.decode_otp_token(otp_token)

    with pytest.raises(RetryableOTPError, match="Invalid OTP"):
        password_service.verify_password_reset_otp(
            db_session, response.reset_token, "999999", payload
        )

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.reset_token, "password_reset"
    )
    assert record.attempts == 1


def test_complete_reset_rejects_mismatched_confirm(db_session, no_notification):
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    payload = otp_service.decode_otp_token(otp_token)
    _, verified_otp_token = password_service.verify_password_reset_otp(
        db_session, response.reset_token, response.development_otp, payload
    )
    verified_payload = otp_service.decode_otp_token(verified_otp_token)

    with pytest.raises(ValueError, match="do not match"):
        password_service.complete_password_reset(
            db_session,
            response.reset_token,
            "New@Pass123",
            "Different@123",
            verified_payload,
        )


def test_complete_reset_without_verified_stage_rejected(db_session, no_notification):
    email = _create_user(db_session)
    response, otp_token = run(password_service.start_password_reset(db_session, email))
    payload = otp_service.decode_otp_token(otp_token)

    with pytest.raises(ValueError, match="OTP has not been verified"):
        password_service.complete_password_reset(
            db_session,
            response.reset_token,
            "New@Pass123",
            "New@Pass123",
            payload,
        )
