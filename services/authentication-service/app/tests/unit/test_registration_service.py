import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from app.core.config import settings
from app.repositories.user_repository import user_repository
from app.repositories.otp_verification_repository import otp_verification_repository
from app.schemas.registration import RegisterRequest
from app.services.registration_service import registration_service
from app.services.otp_service import otp_service, RetryableOTPError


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
    async def fake_send(email, otp_code, purpose, correlation_id=None):
        return None

    monkeypatch.setattr(registration_service, "_send_otp_email", fake_send)


@pytest.fixture()
def fake_tenant(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": True})
        if url.endswith("/organizations/onboarding"):
            return FakeResponse(
                201,
                {"organization_id": 10, "tenant_id": 20, "tenant_code": "T-CODE"},
            )
        if "/activate" in url:
            return FakeResponse(200, {"status": "active"})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.registration_service.call_downstream", fake_call)


@pytest.fixture()
def fake_tenant_conflict(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": False})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.registration_service.call_downstream", fake_call)


@pytest.fixture()
def fake_tenant_onboarding_conflict(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": True})
        if url.endswith("/organizations/onboarding"):
            return FakeResponse(409, {"detail": "Domain 'acme.com' is already registered"})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.registration_service.call_downstream", fake_call)


def _register_request(**overrides):
    defaults = {
        "full_name": "John Doe",
        "email": "user@gmail.com",
        "password": "Str0ng@Pass",
        "confirm_password": "Str0ng@Pass",
        "account_type": "individual",
    }
    defaults.update(overrides)
    return RegisterRequest(**defaults)


def test_start_individual_registration_returns_otp_and_cookie_token(db_session, no_notification):
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    assert response.message
    assert response.registration_token
    assert response.development_otp
    assert otp_token

    payload = otp_service.decode_otp_token(otp_token)
    assert payload["flow_token"] == response.registration_token
    assert payload["email"] == "user@gmail.com"
    assert payload["account_type"] == "individual"

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.registration_token, "registration"
    )
    assert record is not None
    assert record.status == "pending"
    assert record.otp_hash


def test_development_otp_not_exposed_outside_console_mode(
    db_session, no_notification, monkeypatch
):
    monkeypatch.setattr(settings, "EMAIL_DELIVERY_MODE", "smtp")
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    assert response.registration_token
    assert response.development_otp is None
    assert otp_token


def test_development_otp_not_exposed_in_production(
    db_session, no_notification, monkeypatch
):
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "EMAIL_DELIVERY_MODE", "console")
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    assert response.registration_token
    assert response.development_otp is None
    assert otp_token


def test_individual_registration_rejects_business_email(db_session, no_notification):
    req = _register_request(email="admin@company.com")
    with pytest.raises(ValueError, match="personal email"):
        run(registration_service.start_registration(db_session, req))


def test_organization_registration_rejects_personal_email(db_session, no_notification):
    req = _register_request(
        email="user@gmail.com",
        account_type="organization",
        organization_name="Acme",
        organization_type="business",
    )
    with pytest.raises(ValueError, match="official business email"):
        run(registration_service.start_registration(db_session, req))


def test_account_type_mandatory(db_session, no_notification):
    req = _register_request(account_type="")
    with pytest.raises(ValueError, match="Account type"):
        run(registration_service.start_registration(db_session, req))


def test_account_type_casing_normalized(db_session, no_notification):
    req = _register_request(account_type="Individual")
    response, otp_token = run(registration_service.start_registration(db_session, req))
    payload = otp_service.decode_otp_token(otp_token)
    assert payload["account_type"] == "individual"


def test_organization_name_mandatory_for_organization(db_session, no_notification):
    req = _register_request(email="admin@company.com", account_type="organization")
    with pytest.raises(ValueError, match="Organization name"):
        run(registration_service.start_registration(db_session, req))


def test_duplicate_email_rejected(db_session, no_notification):
    run(registration_service.start_registration(db_session, _register_request()))
    with pytest.raises(ValueError, match="already registered"):
        run(registration_service.start_registration(db_session, _register_request()))


def test_password_confirmation_mismatch_rejected(db_session, no_notification):
    req = _register_request(confirm_password="Different@123")
    with pytest.raises(ValueError, match="do not match"):
        run(registration_service.start_registration(db_session, req))


def test_weak_password_rejected(db_session, no_notification):
    req = _register_request(password="weak", confirm_password="weak")
    with pytest.raises(ValueError):
        run(registration_service.start_registration(db_session, req))


def test_verify_registration_otp_creates_and_activates_user(db_session, no_notification):
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    payload = otp_service.decode_otp_token(otp_token)

    result, _ = run(
        registration_service.verify_registration_otp(
            db_session, response.registration_token, response.development_otp, payload
        )
    )
    assert result["message"] == "Registration completed successfully"
    assert result["account_type"] == "individual"

    user = user_repository.get_by_email(db_session, "user@gmail.com")
    assert user is not None
    assert user.is_email_verified is True
    assert user.status == "active"
    assert user.role == "individual_user"

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.registration_token, "registration"
    )
    assert record.status == "verified"


def test_verify_wrong_otp_raises_retryable_error(db_session, no_notification):
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    payload = otp_service.decode_otp_token(otp_token)

    with pytest.raises(RetryableOTPError, match="Invalid OTP"):
        run(
            registration_service.verify_registration_otp(
                db_session, response.registration_token, "999999", payload
            )
        )

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.registration_token, "registration"
    )
    assert record.attempts == 1
    assert user_repository.get_by_email(db_session, "user@gmail.com") is None


def test_verify_expired_otp_raises_error(db_session, no_notification):
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    payload = otp_service.decode_otp_token(otp_token)
    payload["expires_at"] = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()

    with pytest.raises(ValueError):
        run(
            registration_service.verify_registration_otp(
                db_session, response.registration_token, response.development_otp, payload
            )
        )


def test_resend_registration_otp_issues_new_otp(db_session, no_notification):
    response, otp_token = run(
        registration_service.start_registration(db_session, _register_request())
    )
    payload = otp_service.decode_otp_token(otp_token)
    old_hash = payload["otp_hash"]

    new_response, new_otp_token = run(
        registration_service.resend_registration_otp(
            db_session, response.registration_token, payload
        )
    )
    assert new_response.message
    assert new_response.development_otp != response.development_otp

    new_payload = otp_service.decode_otp_token(new_otp_token)
    assert new_payload["otp_hash"] != old_hash


def test_organization_registration_creates_tenant_and_admin(
    db_session, no_notification, fake_tenant
):
    req = _register_request(
        email="admin@company.com",
        account_type="organization",
        organization_name="Acme",
        organization_type="business",
    )
    response, otp_token = run(registration_service.start_registration(db_session, req))
    payload = otp_service.decode_otp_token(otp_token)

    result, _ = run(
        registration_service.verify_registration_otp(
            db_session, response.registration_token, response.development_otp, payload
        )
    )
    assert result["message"] == "Registration completed successfully"
    assert result["organization_id"] == 10
    assert result["tenant_id"] == 20
    assert result["tenant_code"] == "T-CODE"

    user = user_repository.get_by_email(db_session, "admin@company.com")
    assert user.role == "tenant_admin"
    assert user.organization_id == 10
    assert user.tenant_id == 20
    assert user.status == "active"


def test_organization_registration_duplicate_domain_raises_conflict(
    db_session, no_notification, fake_tenant_conflict
):
    req = _register_request(
        email="admin@company.com",
        account_type="organization",
        organization_name="Acme",
        organization_type="business",
    )

    with pytest.raises(HTTPException) as excinfo:
        run(registration_service.start_registration(db_session, req))

    assert excinfo.value.status_code == 409
    assert "already registered" in excinfo.value.detail
    assert user_repository.get_by_email(db_session, "admin@company.com") is None
    assert (
        otp_verification_repository.get_pending_by_email(
            db_session, "admin@company.com", "registration"
        )
        is None
    )


def test_verify_registration_otp_duplicate_domain_does_not_create_user(
    db_session, no_notification, fake_tenant, monkeypatch
):
    req = _register_request(
        email="admin@company.com",
        account_type="organization",
        organization_name="Acme",
        organization_type="business",
    )
    response, otp_token = run(registration_service.start_registration(db_session, req))
    payload = otp_service.decode_otp_token(otp_token)

    async def conflicting_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": False})
        return FakeResponse(200, {})

    monkeypatch.setattr(
        "app.services.registration_service.call_downstream", conflicting_call
    )

    with pytest.raises(HTTPException) as excinfo:
        run(
            registration_service.verify_registration_otp(
                db_session, response.registration_token, response.development_otp, payload
            )
        )

    assert excinfo.value.status_code == 409
    assert "already registered" in excinfo.value.detail
    assert user_repository.get_by_email(db_session, "admin@company.com") is None

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.registration_token, "registration"
    )
    assert record.status == "pending"


def test_verify_otp_onboarding_conflict_leaves_no_partial_user(
    db_session, no_notification, fake_tenant_onboarding_conflict
):
    req = _register_request(
        email="admin@company.com",
        account_type="organization",
        organization_name="Acme",
        organization_type="business",
    )
    response, otp_token = run(registration_service.start_registration(db_session, req))
    payload = otp_service.decode_otp_token(otp_token)

    with pytest.raises(HTTPException) as excinfo:
        run(
            registration_service.verify_registration_otp(
                db_session, response.registration_token, response.development_otp, payload
            )
        )

    assert excinfo.value.status_code == 409
    assert "already registered" in excinfo.value.detail
    assert user_repository.get_by_email(db_session, "admin@company.com") is None

    record = otp_verification_repository.get_latest_by_flow_token(
        db_session, response.registration_token, "registration"
    )
    assert record.status == "pending"
