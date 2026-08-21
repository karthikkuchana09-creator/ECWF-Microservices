import pytest

from app.core.security import hash_password, verify_password
from app.core.config import settings
from app.repositories.user_repository import user_repository
from app.services.registration_service import registration_service
import app.services.password_service as password_service_module


class FakeResponse:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


@pytest.fixture()
def no_email(monkeypatch):
    async def fake_send(email, otp_code, purpose, correlation_id=None):
        return None

    monkeypatch.setattr(registration_service, "_send_otp_email", fake_send)

    async def fake_notification_call(client, method, url, service_label, data=None):
        return FakeResponse(201, {"status": "queued"})

    monkeypatch.setattr(password_service_module, "call_downstream", fake_notification_call)


@pytest.fixture()
def no_downstream(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": True})
        if url.endswith("/organizations/onboarding"):
            return FakeResponse(201, {"organization_id": 10, "tenant_id": 20, "tenant_code": "T-CODE"})
        if "/activate" in url:
            return FakeResponse(200, {"status": "active"})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.registration_service.call_downstream", fake_call)


@pytest.fixture()
def conflicting_domain(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": False})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.registration_service.call_downstream", fake_call)


@pytest.fixture()
def onboarding_conflict(monkeypatch):
    async def fake_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": True})
        if url.endswith("/organizations/onboarding"):
            return FakeResponse(409, {"detail": "Domain 'company.com' is already registered"})
        return FakeResponse(200, {})

    monkeypatch.setattr("app.services.registration_service.call_downstream", fake_call)


def _set_cookie_headers(response):
    return [v for k, v in response.headers.multi_items() if k.lower() == "set-cookie"]


def _individual_payload():
    return {
        "full_name": "John Doe",
        "email": "user@gmail.com",
        "password": "Str0ng@Pass",
        "confirm_password": "Str0ng@Pass",
        "account_type": "individual",
    }


def _organization_payload():
    return {
        "full_name": "Jane Admin",
        "email": "admin@company.com",
        "password": "Str0ng@Pass",
        "confirm_password": "Str0ng@Pass",
        "account_type": "organization",
        "organization_name": "Acme",
        "organization_type": "business",
    }


def _seed_user(session_factory, email="user@gmail.com", password="Str0ng@Pass"):
    db = session_factory()
    user_repository.create(
        db,
        email=email,
        full_name="John Doe",
        password_hash=hash_password(password),
        account_type="individual",
        role="individual_user",
        status="active",
        is_email_verified=True,
    )
    db.close()


# ---------------------------------------------------------------------------
# Registration APIs
# ---------------------------------------------------------------------------

def test_register_sets_http_only_otp_cookie(client, no_email):
    resp = client.post("/api/v1/auth/register", json=_individual_payload())
    assert resp.status_code == 200
    body = resp.json()
    assert body["registration_token"]
    assert body["development_otp"]

    cookies = _set_cookie_headers(resp)
    assert any("otp_token=" in c for c in cookies)
    assert any("HttpOnly" in c for c in cookies)


def test_register_hides_development_otp_outside_console_mode(client, no_email, monkeypatch):
    monkeypatch.setattr(settings, "EMAIL_DELIVERY_MODE", "smtp")
    resp = client.post("/api/v1/auth/register", json=_individual_payload())
    assert resp.status_code == 200
    body = resp.json()
    assert body["registration_token"]
    assert body.get("development_otp") is None


def test_register_hides_development_otp_in_production(client, no_email, monkeypatch):
    monkeypatch.setattr(settings, "APP_ENV", "production")
    monkeypatch.setattr(settings, "EMAIL_DELIVERY_MODE", "console")
    resp = client.post("/api/v1/auth/register", json=_individual_payload())
    assert resp.status_code == 200
    body = resp.json()
    assert body["registration_token"]
    assert body.get("development_otp") is None


def test_register_rejects_business_email_for_individual(client, no_email):
    payload = _individual_payload()
    payload["email"] = "admin@company.com"
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 400


def test_register_rejects_personal_email_for_organization(client, no_email):
    payload = _organization_payload()
    payload["email"] = "user@gmail.com"
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 400


def test_register_rejects_mismatched_password(client, no_email):
    payload = _individual_payload()
    payload["confirm_password"] = "Different@123"
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 400


def test_register_rejects_missing_account_type(client, no_email):
    payload = _individual_payload()
    payload["account_type"] = ""
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 400


def test_full_individual_registration_and_login_flow(client, no_email):
    reg = client.post("/api/v1/auth/register", json=_individual_payload())
    dev_otp = reg.json()["development_otp"]

    verify = client.post("/api/v1/auth/verify-otp", json={"otp_code": dev_otp})
    assert verify.status_code == 200
    assert verify.json()["message"] == "Registration completed successfully"

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
    )
    assert login.status_code == 200
    assert login.json()["access_token"]


def test_verify_otp_with_wrong_code(client, no_email):
    reg = client.post("/api/v1/auth/register", json=_individual_payload())
    verify = client.post("/api/v1/auth/verify-otp", json={"otp_code": "999999"})
    assert verify.status_code == 400
    assert "Invalid OTP" in verify.json()["detail"]


def test_organization_registration_creates_tenant(client, no_email, no_downstream):
    reg = client.post("/api/v1/auth/register", json=_organization_payload())
    dev_otp = reg.json()["development_otp"]

    verify = client.post("/api/v1/auth/verify-otp", json={"otp_code": dev_otp})
    assert verify.status_code == 200
    body = verify.json()
    assert body["organization_id"] == 10
    assert body["tenant_id"] == 20


def test_register_duplicate_org_domain_returns_409(client, no_email, conflicting_domain):
    resp = client.post("/api/v1/auth/register", json=_organization_payload())
    assert resp.status_code == 409
    assert "already registered" in resp.json()["detail"]


def test_verify_otp_duplicate_domain_returns_409_and_creates_no_user(
    client, session_factory, no_email, no_downstream, monkeypatch
):
    reg = client.post("/api/v1/auth/register", json=_organization_payload())
    assert reg.status_code == 200
    dev_otp = reg.json()["development_otp"]

    async def conflicting_call(client, method, url, service_label, data=None):
        if "/organizations/domain/" in url:
            return FakeResponse(200, {"available": False})
        return FakeResponse(200, {})

    monkeypatch.setattr(
        "app.services.registration_service.call_downstream", conflicting_call
    )

    verify = client.post("/api/v1/auth/verify-otp", json={"otp_code": dev_otp})
    assert verify.status_code == 409
    assert "already registered" in verify.json()["detail"]

    db = session_factory()
    assert user_repository.get_by_email(db, "admin@company.com") is None
    db.close()


def test_verify_otp_onboarding_conflict_returns_409_and_leaves_no_partial_user(
    client, session_factory, no_email, onboarding_conflict
):
    reg = client.post("/api/v1/auth/register", json=_organization_payload())
    assert reg.status_code == 200
    dev_otp = reg.json()["development_otp"]

    verify = client.post("/api/v1/auth/verify-otp", json={"otp_code": dev_otp})
    assert verify.status_code == 409
    assert "already registered" in verify.json()["detail"]
    assert "company.com" not in verify.json()["detail"]

    db = session_factory()
    assert user_repository.get_by_email(db, "admin@company.com") is None
    db.close()


# ---------------------------------------------------------------------------
# Authentication APIs
# ---------------------------------------------------------------------------

def test_login_sets_http_only_cookies(client, session_factory):
    _seed_user(session_factory)
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
    )
    assert resp.status_code == 200
    assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN)
    assert client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)

    cookies = _set_cookie_headers(resp)
    assert any("access_token=" in c for c in cookies)
    assert any("refresh_token=" in c for c in cookies)
    assert any("HttpOnly" in c for c in cookies)


def test_login_rejects_wrong_password(client, session_factory):
    _seed_user(session_factory)
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": "user@gmail.com", "password": "Wrong@Pass"},
    )
    assert resp.status_code == 401


def test_me_requires_access_cookie(client, session_factory):
    resp = client.get("/api/v1/auth/me")
    assert resp.status_code == 401

    _seed_user(session_factory)
    client.post(
        "/api/v1/auth/login",
        json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
    )
    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["email"] == "user@gmail.com"


def test_refresh_token_flow_and_logout(client, session_factory):
    _seed_user(session_factory)
    client.post(
        "/api/v1/auth/login",
        json={"email": "user@gmail.com", "password": "Str0ng@Pass"},
    )
    refresh = client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)

    refreshed = client.post(
        "/api/v1/auth/refresh-token", json={"refresh_token": refresh}
    )
    assert refreshed.status_code == 200
    assert refreshed.json()["access_token"]

    old_refresh = refresh
    refresh = client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN)
    assert refresh != old_refresh

    logout = client.post("/api/v1/auth/logout")
    assert logout.status_code == 200
    assert client.cookies.get(settings.COOKIE_NAME_ACCESS_TOKEN) is None
    assert client.cookies.get(settings.COOKIE_NAME_REFRESH_TOKEN) is None

    used_again = client.post(
        "/api/v1/auth/refresh-token", json={"refresh_token": refresh}
    )
    assert used_again.status_code == 401

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 401


# ---------------------------------------------------------------------------
# Password Management APIs
# ---------------------------------------------------------------------------

def test_forgot_password_reset_flow(client, session_factory, no_email):
    _seed_user(session_factory)

    forgot = client.post("/api/v1/auth/forgot-password", json={"email": "user@gmail.com"})
    assert forgot.status_code == 200
    dev_otp = forgot.json()["development_otp"]
    assert dev_otp
    cookies = _set_cookie_headers(forgot)
    assert any("otp_token=" in c for c in cookies)

    verify = client.post("/api/v1/auth/verify-forgot-otp", json={"otp_code": dev_otp})
    assert verify.status_code == 200
    assert verify.json()["message"] == "OTP verified successfully"

    reset = client.post(
        "/api/v1/auth/reset-password",
        json={
            "new_password": "New@Pass123",
            "confirm_new_password": "New@Pass123",
        },
    )
    assert reset.status_code == 200
    assert reset.json()["message"] == "Password reset successfully"

    db = session_factory()
    user = user_repository.get_by_email(db, "user@gmail.com")
    assert verify_password("New@Pass123", user.password_hash) is True
    assert verify_password("Str0ng@Pass", user.password_hash) is False
    db.close()

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "user@gmail.com", "password": "New@Pass123"},
    )
    assert login.status_code == 200


def test_forgot_password_unknown_email_returns_safe_message(client, no_email):
    resp = client.post("/api/v1/auth/forgot-password", json={"email": "ghost@company.com"})
    assert resp.status_code == 200
    assert "sent" in resp.json()["message"]
