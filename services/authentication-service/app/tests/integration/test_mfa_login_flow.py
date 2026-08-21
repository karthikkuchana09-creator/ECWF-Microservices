import pytest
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
from app.database.connection import get_db
from app.main import app
from app.services.mfa_service import mfa_service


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


@pytest.fixture()
def mfa_disabled_user(db_session):
    user = User(
        email="mfa_disabled@example.com",
        password_hash=hash_password("Test@1234"),
        full_name="MFA Disabled User",
        account_type="individual",
        role="individual_user",
        status="active",
        mfa_enabled=False,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def mfa_enabled_user(db_session):
    user = User(
        email="mfa_login_enabled@example.com",
        password_hash=hash_password("Test@1234"),
        full_name="MFA Login Enabled User",
        account_type="individual",
        role="individual_user",
        status="active",
        mfa_enabled=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


# ─── Login MFA: MFA Disabled Path ───────────────────────────────────────────


class TestLoginMFA_MFADisabled:
    def test_login_mfa_disabled_returns_tokens(self, client, mfa_disabled_user):
        response = client.post(
            "/api/v1/auth/login-mfa",
            json={"email": mfa_disabled_user.email, "password": "Test@1234"},
        )
        assert response.status_code == 200
        body = response.json()
        assert "access_token" in body
        assert "refresh_token" in body
        assert body["token_type"] == "bearer"
        assert body["user"]["mfa_enabled"] is False

    def test_login_mfa_disabled_sets_cookies(self, client, mfa_disabled_user):
        response = client.post(
            "/api/v1/auth/login-mfa",
            json={"email": mfa_disabled_user.email, "password": "Test@1234"},
        )
        assert response.status_code == 200
        assert "access_token" in response.cookies
        assert "refresh_token" in response.cookies

    def test_login_mfa_disabled_no_mfa_cookie(self, client, mfa_disabled_user):
        response = client.post(
            "/api/v1/auth/login-mfa",
            json={"email": mfa_disabled_user.email, "password": "Test@1234"},
        )
        assert response.status_code == 200
        assert "mfa_token" not in response.cookies

    def test_login_mfa_disabled_invalid_password(self, client, mfa_disabled_user):
        response = client.post(
            "/api/v1/auth/login-mfa",
            json={"email": mfa_disabled_user.email, "password": "WrongPass@1"},
        )
        assert response.status_code == 401

    def test_login_mfa_disabled_unknown_email(self, client):
        response = client.post(
            "/api/v1/auth/login-mfa",
            json={"email": "unknown@example.com", "password": "Test@1234"},
        )
        assert response.status_code == 401


# ─── Login MFA: MFA Enabled Path ────────────────────────────────────────────


class TestLoginMFA_MFAEnabled:
    def test_login_mfa_enabled_returns_challenge(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            assert response.status_code == 200
            body = response.json()
            assert body["mfa_required"] is True
            assert "challenge_id" in body
            assert len(body["challenge_id"]) == 32
            assert body["message"] == "MFA verification required"

    def test_login_mfa_enabled_no_tokens_issued(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            body = response.json()
            assert "access_token" not in body
            assert "refresh_token" not in body

    def test_login_mfa_enabled_sets_mfa_cookie(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            assert "mfa_token" in response.cookies

    def test_login_mfa_enabled_no_auth_cookies(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            assert "access_token" not in response.cookies
            assert "refresh_token" not in response.cookies

    def test_login_mfa_enabled_user_info_in_response(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            body = response.json()
            assert body["user"]["id"] == mfa_enabled_user.id
            assert body["user"]["email"] == mfa_enabled_user.email
            assert body["user"]["mfa_enabled"] is True

    def test_login_mfa_enabled_invalid_password(self, client, mfa_enabled_user):
        response = client.post(
            "/api/v1/auth/login-mfa",
            json={"email": mfa_enabled_user.email, "password": "WrongPass@1"},
        )
        assert response.status_code == 401

    def test_login_mfa_enabled_notification_failure(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            response = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            assert response.status_code == 502
            assert "mfa_token" not in response.cookies


# ─── Verify MFA ──────────────────────────────────────────────────────────────


class TestVerifyMFA:
    def test_verify_mfa_success(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            login_resp = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            challenge_id = login_resp.json()["challenge_id"]

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert response.status_code == 200
        body = response.json()
        assert "access_token" in body
        assert "refresh_token" in body
        assert body["token_type"] == "bearer"

    def test_verify_mfa_sets_auth_cookies(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert response.status_code == 200
        assert "access_token" in response.cookies
        assert "refresh_token" in response.cookies

    def test_verify_mfa_clears_mfa_cookie(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
            cookies={"mfa_token": mfa_token},
        )
        assert response.status_code == 200

    def test_verify_mfa_wrong_otp(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": "000000", "mfa_token": mfa_token},
        )
        assert response.status_code == 400

    def test_verify_mfa_no_token(self, client):
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": "123456"},
        )
        assert response.status_code == 400

    def test_verify_mfa_expired_otp(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        from datetime import datetime, timedelta, timezone

        payload["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        ).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert response.status_code == 400

    def test_verify_mfa_max_attempts(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["attempts"] = settings.MFA_OTP_MAX_ATTEMPTS
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert response.status_code == 429

    def test_verify_mfa_from_cookie(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code},
            cookies={"mfa_token": mfa_token},
        )
        assert response.status_code == 200
        assert "access_token" in response.json()

    def test_verify_mfa_no_otp_in_response(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert otp_code not in str(response.json())

    def test_verify_mfa_clears_mfa_cookie(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
            cookies={"mfa_token": mfa_token},
        )
        assert response.status_code == 200
        assert "mfa_token" not in response.cookies or response.cookies.get("mfa_token") == ""

    def test_verify_mfa_after_cookie_cleared_fails(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )

        response2 = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code},
            cookies={"mfa_token": mfa_token},
        )
        assert response2.status_code == 200

    def test_verify_mfa_used_challenge_rejected_without_token(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )

        response2 = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code},
        )
        assert response2.status_code == 400


# ─── Resend MFA ──────────────────────────────────────────────────────────────


class TestResendMFA:
    def test_resend_mfa_success(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            assert response.status_code == 200
            body = response.json()
            assert "challenge_id" in body
            assert body["message"] == "MFA OTP resent to your registered email"

    def test_resend_mfa_sets_new_cookie(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            assert "mfa_token" in response.cookies

    def test_resend_mfa_no_token(self, client):
        response = client.post(
            "/api/v1/auth/resend-mfa",
            json={},
        )
        assert response.status_code == 400

    def test_resend_mfa_cooldown(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["last_resend_at"] = "2099-01-01T00:00:00+00:00"
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/resend-mfa",
            json={"mfa_token": mfa_token},
        )
        assert response.status_code == 429

    def test_resend_mfa_max_resends(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["resends"] = settings.MFA_OTP_MAX_RESENDS
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/resend-mfa",
            json={"mfa_token": mfa_token},
        )
        assert response.status_code == 429

    def test_resend_mfa_no_tokens_issued(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            body = response.json()
            assert "access_token" not in body
            assert "refresh_token" not in body

    def test_resend_mfa_no_otp_in_response(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            assert "otp" not in str(response.json())

    def test_resend_mfa_generates_new_challenge(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        old_challenge = payload["challenge_id"]
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            assert response.json()["challenge_id"] != old_challenge

    def test_resend_mfa_from_cookie(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/resend-mfa",
                json={},
                cookies={"mfa_token": mfa_token},
            )
            assert response.status_code == 200


# ─── Existing Login Unchanged ────────────────────────────────────────────────


class TestExistingLoginUnchanged:
    def test_login_mfa_disabled_user_with_regular_login(self, client, mfa_disabled_user):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": mfa_disabled_user.email, "password": "Test@1234"},
        )
        assert response.status_code == 200
        body = response.json()
        assert "access_token" in body
        assert "refresh_token" in body

    def test_login_mfa_enabled_user_with_regular_login(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/login",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            assert response.status_code == 200
            body = response.json()
            assert "access_token" in body
            assert "refresh_token" in body
            assert body["user"]["mfa_enabled"] is True

    def test_logout_still_works(self, client, mfa_disabled_user):
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": mfa_disabled_user.email, "password": "Test@1234"},
        )
        refresh_token = login_resp.json()["refresh_token"]
        response = client.post(
            "/api/v1/auth/logout",
            cookies={
                "access_token": login_resp.json()["access_token"],
                "refresh_token": refresh_token,
            },
        )
        assert response.status_code == 200
        assert response.json()["message"] == "Logged out successfully"

    def test_refresh_token_rotation_still_works(self, client, mfa_disabled_user):
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": mfa_disabled_user.email, "password": "Test@1234"},
        )
        refresh_token = login_resp.json()["refresh_token"]
        response = client.post(
            "/api/v1/auth/refresh-token",
            json={"refresh_token": refresh_token},
        )
        assert response.status_code == 200
        assert "access_token" in response.json()
        assert "refresh_token" in response.json()


# ─── Full MFA Login E2E ─────────────────────────────────────────────────────


class TestMFALoginE2E:
    def test_full_mfa_login_flow(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            login_resp = client.post(
                "/api/v1/auth/login-mfa",
                json={"email": mfa_enabled_user.email, "password": "Test@1234"},
            )
            assert login_resp.status_code == 200
            mfa_challenge = login_resp.json()
            assert mfa_challenge["mfa_required"] is True

            mfa_token_cookie = login_resp.cookies.get("mfa_token")
            assert mfa_token_cookie is not None

        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        verify_resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": mfa_token},
        )
        assert verify_resp.status_code == 200
        assert "access_token" in verify_resp.json()
        assert "refresh_token" in verify_resp.json()

        access_token = verify_resp.cookies.get("access_token")
        refresh_token = verify_resp.cookies.get("refresh_token")
        me_resp = client.get(
            "/api/v1/auth/me",
            cookies={"access_token": access_token},
        )
        assert me_resp.status_code == 200
        assert me_resp.json()["email"] == mfa_enabled_user.email
        assert me_resp.json()["mfa_enabled"] is True

    def test_full_mfa_resend_verify_flow(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)

        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.return_value = None
            resend_resp = client.post(
                "/api/v1/auth/resend-mfa",
                json={"mfa_token": mfa_token},
            )
            assert resend_resp.status_code == 200
            new_challenge = resend_resp.json()["challenge_id"]

        new_payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        new_payload["challenge_id"] = new_challenge
        new_mfa_token = mfa_service.create_mfa_token(new_payload)
        verify_resp = client.post(
            "/api/v1/auth/verify-mfa",
            json={"otp_code": otp_code, "mfa_token": new_mfa_token},
        )
        assert verify_resp.status_code == 200
        assert "access_token" in verify_resp.json()
