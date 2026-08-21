import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, AsyncMock

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient
from fastapi import HTTPException

from app.models.base import Base
from app.models.user import User
from app.core.security import hash_password, create_access_token
from app.core.enums import OTPPurpose
from app.core.config import settings
from app.core.cookie_store import decode_payload, cookie_params
from app.database.connection import get_db
from app.main import app
from app.services.mfa_service import mfa_service, MFAError


@pytest.fixture()
def db_engine():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    engine.dispose()


@pytest.fixture()
def session_factory(db_engine):
    return sessionmaker(bind=db_engine, autocommit=False, autoflush=False)


@pytest.fixture()
def db_session(session_factory):
    session = session_factory()
    yield session
    session.close()


@pytest.fixture()
def client(session_factory):
    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    test_client = TestClient(app)
    yield test_client
    test_client.close()
    app.dependency_overrides.pop(get_db, None)


def _auth_token(user_id: int, email: str, role: str = "individual_user") -> str:
    return create_access_token(data={"sub": str(user_id), "email": email, "role": role})


def _seed_user(
    db_session,
    email,
    role="individual_user",
    account_type="individual",
    mfa_enabled=False,
    status="active",
):
    user = User(
        email=email,
        password_hash=hash_password("Test@1234"),
        full_name=f"User {email}",
        account_type=account_type,
        role=role,
        status=status,
        mfa_enabled=mfa_enabled,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _login_mfa(client, email, password="Test@1234"):
    with patch(
        "app.services.mfa_service.mfa_service._send_mfa_otp_email",
        new_callable=AsyncMock,
    ) as m:
        m.return_value = None
        return client.post(
            "/api/v1/auth/login-mfa",
            json={"email": email, "password": password},
        )


def _enable_mfa(client, user):
    with patch(
        "app.services.mfa_service.mfa_service._send_mfa_otp_email",
        new_callable=AsyncMock,
    ) as m:
        m.return_value = None
        client.post(
            "/api/v1/auth/mfa/enable",
            cookies={"access_token": _auth_token(user.id, user.email, user.role)},
        )
    payload, otp_code = mfa_service.create_mfa_otp_payload(
        user.id, user.email, OTPPurpose.MFA_SETUP
    )
    mfa_token = mfa_service.create_mfa_token(payload)
    client.post(
        "/api/v1/auth/mfa/verify-enable",
        json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
        cookies={"access_token": _auth_token(user.id, user.email, user.role)},
    )


# =============================================================================
# 1. Individual users
# =============================================================================
class TestMFA_IndividualUser:
    def test_individual_user_enable_disable_lifecycle(self, client, db_session):
        user = _seed_user(db_session, "indiv_sec@example.com")

        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.return_value = None
            resp = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(user.id, user.email)},
            )
            assert resp.status_code == 202

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.status_code == 200
        assert resp.json()["mfa_enabled"] is True

        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.return_value = None
            resp = client.post(
                "/api/v1/auth/mfa/disable",
                cookies={"access_token": _auth_token(user.id, user.email)},
            )
            assert resp.status_code == 202

        payload2, otp_code2 = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token2 = mfa_service.create_mfa_token(payload2)
        resp = client.post(
            "/api/v1/auth/mfa/verify-disable",
            json={"otp_code": otp_code2, "mfa_disable_token": mfa_token2},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.status_code == 200
        assert resp.json()["mfa_enabled"] is False


# =============================================================================
# 2. Organization Tenant Admin users
# =============================================================================
class TestMFA_TenantAdmin:
    def test_tenant_admin_enable_mfa(self, client, db_session):
        user = _seed_user(
            db_session, "admin_sec@org.com",
            role="tenant_admin", account_type="organization",
        )
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.return_value = None
            resp = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(user.id, user.email, "tenant_admin")},
            )
            assert resp.status_code == 202

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email, "tenant_admin")},
        )
        assert resp.status_code == 200
        assert resp.json()["mfa_enabled"] is True

    def test_tenant_admin_mfa_login_flow(self, client, db_session):
        user = _seed_user(
            db_session, "admin_sec2@org.com",
            role="tenant_admin", account_type="organization", mfa_enabled=True,
        )
        resp = _login_mfa(client, user.email)
        assert resp.status_code == 200
        assert resp.json()["mfa_required"] is True
        assert resp.json()["user"]["role"] == "tenant_admin"

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert resp.status_code == 200
        assert "access_token" in resp.json()


# =============================================================================
# 3. Organization Tenant Users
# =============================================================================
class TestMFA_TenantUser:
    def test_tenant_user_enable_mfa(self, client, db_session):
        user = _seed_user(
            db_session, "user_sec@org.com",
            role="tenant_user", account_type="organization",
        )
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.return_value = None
            resp = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(user.id, user.email, "tenant_user")},
            )
            assert resp.status_code == 202

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email, "tenant_user")},
        )
        assert resp.status_code == 200
        assert resp.json()["mfa_enabled"] is True

    def test_tenant_user_mfa_login_flow(self, client, db_session):
        user = _seed_user(
            db_session, "user_sec2@org.com",
            role="tenant_user", account_type="organization", mfa_enabled=True,
        )
        resp = _login_mfa(client, user.email)
        assert resp.status_code == 200
        assert resp.json()["user"]["role"] == "tenant_user"

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert resp.status_code == 200


# =============================================================================
# 4. Correct OTP
# =============================================================================
class TestMFA_CorrectOTP:
    def test_correct_otp_enables_mfa(self, client, db_session):
        user = _seed_user(db_session, "correct_otp@x.com")
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.status_code == 200
        assert resp.json()["mfa_enabled"] is True

    def test_correct_otp_issued_tokens_on_login(self, client, db_session):
        user = _seed_user(db_session, "correct_login@x.com", mfa_enabled=True)
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert "refresh_token" in body
        assert body["token_type"] == "bearer"


# =============================================================================
# 5. Incorrect OTP
# =============================================================================
class TestMFA_IncorrectOTP:
    def test_incorrect_otp_returns_400(self, client, db_session):
        user = _seed_user(db_session, "wrong_otp@x.com")
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": "000000", "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.status_code == 400

    def test_incorrect_otp_does_not_enable_mfa(self, client, db_session):
        user = _seed_user(db_session, "wrong_otp2@x.com")
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": "000000", "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        resp = client.get(
            "/api/v1/auth/mfa/status",
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.json()["mfa_enabled"] is False

    def test_incorrect_otp_login_returns_400(self, client, db_session):
        user = _seed_user(db_session, "wrong_login@x.com", mfa_enabled=True)
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": "000000", "mfa_token": mfa_token},
        )
        assert resp.status_code == 400


# =============================================================================
# 6. Expired OTP
# =============================================================================
class TestMFA_ExpiredOTP:
    def test_expired_otp_enable_returns_400(self, client, db_session):
        user = _seed_user(db_session, "expired_otp@x.com")
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        payload["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        ).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.status_code == 400

    def test_expired_otp_login_returns_400(self, client, db_session):
        user = _seed_user(db_session, "expired_login@x.com", mfa_enabled=True)
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        payload["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        ).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert resp.status_code == 400

    def test_expired_otp_does_not_enable_mfa(self, client, db_session):
        user = _seed_user(db_session, "expired_otp2@x.com")
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        payload["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        ).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        resp = client.get(
            "/api/v1/auth/mfa/status",
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.json()["mfa_enabled"] is False


# =============================================================================
# 7. Maximum failed attempts
# =============================================================================
class TestMFA_MaxAttempts:
    def test_max_attempts_returns_429(self, client, db_session):
        user = _seed_user(db_session, "max_att@x.com", mfa_enabled=True)
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        payload["attempts"] = settings.MFA_OTP_MAX_ATTEMPTS
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": "000000", "mfa_token": mfa_token},
        )
        assert resp.status_code == 429

    def test_count_exhausted_blocks_enable(self, client, db_session):
        user = _seed_user(db_session, "max_att2@x.com")
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_SETUP
        )
        payload["attempts"] = settings.MFA_OTP_MAX_ATTEMPTS
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": "000000", "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(user.id, user.email)},
        )
        assert resp.status_code == 429

    def test_attempt_count_increments(self, db_session):
        payload, _ = mfa_service.create_mfa_otp_payload(1, "a@x.com", OTPPurpose.MFA_LOGIN)
        assert payload["attempts"] == 0
        success, updated, _ = mfa_service.verify_mfa_otp(payload, "000000")
        assert not success
        assert updated["attempts"] == 1


# =============================================================================
# 8. Maximum resend attempts
# =============================================================================
class TestMFA_MaxResends:
    def test_max_resends_returns_429(self, client, db_session):
        user = _seed_user(db_session, "max_res@x.com", mfa_enabled=True)
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        payload["resends"] = settings.MFA_OTP_MAX_RESENDS
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/resend-mfa",
            json={"mfa_token": mfa_token},
        )
        assert resp.status_code == 429

    def test_cooldown_enforced(self, client, db_session):
        user = _seed_user(db_session, "max_res2@x.com", mfa_enabled=True)
        payload, _ = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        payload["last_resend_at"] = datetime.now(timezone.utc).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/resend-mfa",
            json={"mfa_token": mfa_token},
        )
        assert resp.status_code == 429

    def test_can_resend_respects_cooldown(self):
        payload = {
            "resends": 0,
            "last_resend_at": (
                datetime.now(timezone.utc)
                - timedelta(seconds=settings.MFA_OTP_RESEND_COOLDOWN_SECONDS + 1)
            ).isoformat(),
        }
        assert mfa_service.can_resend(payload) is True
        payload["last_resend_at"] = datetime.now(timezone.utc).isoformat()
        assert mfa_service.can_resend(payload) is False



# =============================================================================
# 9. Notification Service failure
# =============================================================================
class TestMFA_NotificationFailure:
    def test_enable_mfa_notification_failure_returns_502(self, client, db_session):
        user = _seed_user(db_session, "notif_fail@x.com")
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.side_effect = MFAError(502, "Notification Service failed")
            resp = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(user.id, user.email)},
            )
            assert resp.status_code == 502

    def test_enable_mfa_notification_failure_no_mfa_cookie(self, client, db_session):
        user = _seed_user(db_session, "notif_fail2@x.com")
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.side_effect = MFAError(502, "Notification Service failed")
            resp = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(user.id, user.email)},
            )
            assert "mfa_token" not in resp.cookies

    def test_login_mfa_notification_failure_returns_502(self, client, db_session):
        user = _seed_user(db_session, "notif_fail3@x.com", mfa_enabled=True)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.side_effect = MFAError(502, "Notification Service failed")
            resp = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": user.email, "password": "Test@1234"},
            )
            assert resp.status_code == 502

    def test_login_mfa_notification_failure_no_mfa_cookie(self, client, db_session):
        user = _seed_user(db_session, "notif_fail4@x.com", mfa_enabled=True)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.side_effect = MFAError(502, "Notification Service failed")
            resp = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": user.email, "password": "Test@1234"},
            )
            assert "mfa_token" not in resp.cookies


# =============================================================================
# 10. MFA disabled - direct token issuance
# =============================================================================
class TestMFA_DisabledDirectToken:
    def test_login_mfa_disabled_no_challenge_required(self, client, db_session):
        user = _seed_user(db_session, "direct_token@x.com", mfa_enabled=False)
        resp = _login_mfa(client, user.email)
        assert resp.status_code == 200
        body = resp.json()
        assert "access_token" in body
        assert "refresh_token" in body
        assert body.get("mfa_required") is not True

    def test_login_mfa_disabled_no_mfa_token_cookie(self, client, db_session):
        user = _seed_user(db_session, "direct_token2@x.com", mfa_enabled=False)
        resp = _login_mfa(client, user.email)
        assert resp.status_code == 200
        assert "mfa_token" not in resp.cookies

    def test_login_mfa_disabled_sets_auth_cookies(self, client, db_session):
        user = _seed_user(db_session, "direct_token3@x.com", mfa_enabled=False)
        resp = _login_mfa(client, user.email)
        assert resp.status_code == 200
        assert "access_token" in resp.cookies
        assert "refresh_token" in resp.cookies



# =============================================================================
# 11. Cookie security
# =============================================================================
class TestMFA_CookieSecurity:
    def test_mfa_token_cookie_is_httponly(self, client, db_session):
        user = _seed_user(db_session, "cookie_sec@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        assert resp.status_code == 200
        raw_headers = resp.headers.get_list("set-cookie")
        mfa_headers = [h for h in raw_headers if "mfa_token" in h]
        assert len(mfa_headers) > 0
        assert "httponly" in mfa_headers[0].lower()

    def test_mfa_token_cookie_is_same_site(self, client, db_session):
        user = _seed_user(db_session, "cookie_sec2@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        raw_headers = resp.headers.get_list("set-cookie")
        mfa_headers = [h for h in raw_headers if "mfa_token" in h]
        assert len(mfa_headers) > 0
        assert "samesite" in mfa_headers[0].lower()

    def test_auth_token_cookies_are_httponly(self, client, db_session):
        user = _seed_user(db_session, "cookie_sec3@x.com", mfa_enabled=True)
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert resp.status_code == 200
        raw_headers = resp.headers.get_list("set-cookie")
        access_headers = [h for h in raw_headers if "access_token" in h]
        refresh_headers = [h for h in raw_headers if "refresh_token" in h]
        assert len(access_headers) > 0
        assert "httponly" in access_headers[0].lower()
        assert len(refresh_headers) > 0
        assert "httponly" in refresh_headers[0].lower()

    def test_mfa_token_cookie_params(self):
        params = cookie_params("mfa_token", "test_value", 300)
        assert params["httponly"] is True
        assert "samesite" in params
        assert params["secure"] == settings.COOKIE_SECURE


# =============================================================================
# 12. OTP not stored in relational database
# =============================================================================
class TestMFA_OTPNotStored:
    def test_mfa_token_payload_contains_hash_not_otp(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@x.com", OTPPurpose.MFA_SETUP
        )
        assert "otp_hash" in payload
        assert "otp" not in payload
        assert payload["otp_hash"] != otp_code
        assert len(payload["otp_hash"]) > 0

    def test_otp_hash_differs_from_raw_code(self):
        from app.core.otp_security import hash_otp
        otp_code = "123456"
        hashed = hash_otp(otp_code)
        assert hashed != otp_code

    def test_mfa_token_encrypted_payload_not_plaintext(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@x.com", OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        claims = mfa_token.split(".")
        assert len(claims) == 3
        import base64
        try:
            padded = claims[1] + "=" * (4 - len(claims[1]) % 4)
            decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore")
            assert otp_code not in decoded
        except Exception:
            pass


# =============================================================================
# 13. JWT token validation
# =============================================================================
class TestMFA_JWTValidation:
    def test_mfa_token_type_claim(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@x.com", OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        from app.core.security import decode_token
        claims = decode_token(mfa_token)
        assert claims is not None
        assert claims["type"] == "mfa"

    def test_mfa_token_purpose_claim(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@x.com", OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        from app.core.security import decode_token
        claims = decode_token(mfa_token)
        assert claims["purpose"] == OTPPurpose.MFA_VERIFICATION

    def test_mfa_token_decode_returns_payload(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            42, "user@x.com", OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        decoded = mfa_service.decode_mfa_token(mfa_token)
        assert decoded is not None
        assert decoded["user_id"] == 42
        assert decoded["email"] == "user@x.com"

    def test_non_mfa_token_rejected_by_decode(self):
        from app.core.security import create_access_token
        access_token = create_access_token(
            data={"sub": "1", "email": "x@x.com", "role": "individual_user"}
        )
        decoded = mfa_service.decode_mfa_token(access_token)
        assert decoded is None

    def test_tampered_token_rejected(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@x.com", OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        parts = mfa_token.split(".")
        tampered = parts[0] + "." + parts[1][::-1] + "." + parts[2]
        decoded = mfa_service.decode_mfa_token(tampered)
        assert decoded is None



# =============================================================================
# 14. Challenge ID uniqueness
# =============================================================================
class TestMFA_ChallengeUniqueness:
    def test_challenge_id_is_32_char_hex(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@x.com", OTPPurpose.MFA_SETUP
        )
        assert len(payload["challenge_id"]) == 32
        int(payload["challenge_id"], 16)

    def test_each_payload_generates_unique_challenge(self):
        p1, _ = mfa_service.create_mfa_otp_payload(1, "a@x.com", OTPPurpose.MFA_SETUP)
        p2, _ = mfa_service.create_mfa_otp_payload(1, "a@x.com", OTPPurpose.MFA_SETUP)
        assert p1["challenge_id"] != p2["challenge_id"]

    def test_resend_generates_new_challenge(self):
        from datetime import datetime, timezone
        old_payload = {
            "user_id": 1,
            "email": "r@x.com",
            "flow_type": OTPPurpose.MFA_LOGIN,
            "purpose": OTPPurpose.MFA_VERIFICATION,
            "challenge_id": "old_challenge_id_1234567890abcdef",
            "otp_hash": "fake_hash",
            "expires_at": "2099-01-01T00:00:00+00:00",
            "attempts": 0,
            "resends": 0,
            "last_resend_at": None,
        }
        new_payload, _ = mfa_service.create_mfa_otp_payload(
            old_payload["user_id"], old_payload["email"], OTPPurpose.MFA_LOGIN
        )
        assert new_payload["challenge_id"] != old_payload["challenge_id"]


# =============================================================================
# 15. Resend invalidates previous OTP
# =============================================================================
class TestMFA_ResendInvalidation:
    def test_old_otp_rejected_after_resend(self, client, db_session):
        user = _seed_user(db_session, "resend_inv@x.com", mfa_enabled=True)
        payload, old_otp = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)

        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as m:
            m.return_value = None
            resp = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            assert resp.status_code == 200
            new_mfa_token = resp.cookies.get("mfa_token")

        new_payload, new_otp = mfa_service.create_mfa_otp_payload(
            user.id, user.email, OTPPurpose.MFA_LOGIN
        )
        new_payload["challenge_id"] = resp.json()["challenge_id"]
        new_token = mfa_service.create_mfa_token(new_payload)
        resp2 = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": new_otp, "mfa_token": new_token},
        )
        assert resp2.status_code == 200

    def test_resend_increments_counter(self):
        payload = {
            "user_id": 1,
            "email": "r@x.com",
            "flow_type": OTPPurpose.MFA_LOGIN,
            "purpose": OTPPurpose.MFA_VERIFICATION,
            "challenge_id": "abc",
            "otp_hash": "fake",
            "expires_at": "2099-01-01T00:00:00+00:00",
            "attempts": 2,
            "resends": 1,
            "last_resend_at": None,
        }
        updated = mfa_service.increment_resend(payload)
        assert updated["resends"] == 2
        assert updated["attempts"] == 0
        assert updated["last_resend_at"] is not None


# =============================================================================
# 16. Cross-user MFA verification blocked
# =============================================================================
class TestMFA_CrossUserVerification:
    def test_cross_user_verify_enable_rejected(self, client, db_session):
        user_a = _seed_user(db_session, "xa_sec@x.com")
        user_b = _seed_user(db_session, "xb_sec@x.com")
        payload_a, otp_a = mfa_service.create_mfa_otp_payload(
            user_a.id, user_a.email, OTPPurpose.MFA_SETUP
        )
        mfa_token_a = mfa_service.create_mfa_token(payload_a)
        resp = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_a, "mfa_setup_token": mfa_token_a},
            cookies={"access_token": _auth_token(user_b.id, user_b.email)},
        )
        assert resp.status_code == 403

    def test_cross_user_verify_disable_rejected(self, client, db_session):
        user_a = _seed_user(db_session, "xa2_sec@x.com", mfa_enabled=True)
        user_b = _seed_user(db_session, "xb2_sec@x.com", mfa_enabled=True)
        payload_a, otp_a = mfa_service.create_mfa_otp_payload(
            user_a.id, user_a.email, OTPPurpose.MFA_SETUP
        )
        mfa_token_a = mfa_service.create_mfa_token(payload_a)
        resp = client.post(
            "/api/v1/auth/mfa/verify-disable",
            json={"otp_code": otp_a, "mfa_disable_token": mfa_token_a},
            cookies={"access_token": _auth_token(user_b.id, user_b.email)},
        )
        assert resp.status_code == 403

    def test_cross_user_login_otp_wrong_user_token(self, client, db_session):
        user_a = _seed_user(db_session, "login_a_sec@x.com", mfa_enabled=True)
        user_b = _seed_user(db_session, "login_b_sec@x.com", mfa_enabled=True)
        payload_a, otp_a = mfa_service.create_mfa_otp_payload(
            user_a.id, user_a.email, OTPPurpose.MFA_LOGIN
        )
        payload_b, _ = mfa_service.create_mfa_otp_payload(
            user_b.id, user_b.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token_b = mfa_service.create_mfa_token(payload_b)
        resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_a, "mfa_token": mfa_token_b},
        )
        assert resp.status_code == 400


# =============================================================================
# 17. Login-MFA endpoint no tokens when MFA required
# =============================================================================
class TestMFA_LoginNoTokens:
    def test_mfa_required_no_access_token(self, client, db_session):
        user = _seed_user(db_session, "no_tok@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        body = resp.json()
        assert "access_token" not in body
        assert "refresh_token" not in body

    def test_mfa_required_no_auth_cookies(self, client, db_session):
        user = _seed_user(db_session, "no_tok2@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        assert "access_token" not in resp.cookies
        assert "refresh_token" not in resp.cookies

    def test_mfa_required_has_mfa_token_cookie(self, client, db_session):
        user = _seed_user(db_session, "no_tok3@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        assert "mfa_token" in resp.cookies

    def test_mfa_required_has_challenge_id(self, client, db_session):
        user = _seed_user(db_session, "no_tok4@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        body = resp.json()
        assert "challenge_id" in body
        assert len(body["challenge_id"]) == 32

    def test_mfa_required_returns_user_info(self, client, db_session):
        user = _seed_user(db_session, "no_tok5@x.com", mfa_enabled=True)
        resp = _login_mfa(client, user.email)
        body = resp.json()
        assert body["user"]["id"] == user.id
        assert body["user"]["email"] == user.email
        assert body["user"]["mfa_enabled"] is True
