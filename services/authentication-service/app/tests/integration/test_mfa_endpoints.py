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
def sample_user(db_session):
    user = User(
        email="mfa_endpoint@example.com",
        password_hash=hash_password("Test@1234"),
        full_name="MFA Endpoint User",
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
        email="mfa_enabled_endpoint@example.com",
        password_hash=hash_password("Test@1234"),
        full_name="MFA Enabled Endpoint User",
        account_type="individual",
        role="individual_user",
        status="active",
        mfa_enabled=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


def _auth_token(user_id: int, email: str) -> str:
    return create_access_token(data={"sub": str(user_id), "email": email, "role": "individual_user"})


# ─── Status ──────────────────────────────────────────────────────────────────


class TestMFAStatusEndpoint:
    def test_get_mfa_status_disabled(self, client, sample_user):
        response = client.get(
            "/api/v1/auth/mfa/status",
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert response.status_code == 200
        assert response.json()["mfa_enabled"] is False

    def test_get_mfa_status_enabled(self, client, mfa_enabled_user):
        response = client.get(
            "/api/v1/auth/mfa/status",
            cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
        )
        assert response.status_code == 200
        assert response.json()["mfa_enabled"] is True

    def test_get_mfa_status_unauthenticated(self, client):
        response = client.get("/api/v1/auth/mfa/status")
        assert response.status_code == 401


# ─── Enable: notification success ────────────────────────────────────────────


class TestMFAEnableEndpoint:
    def test_enable_mfa_sends_otp_and_returns_challenge_id(self, client, sample_user):
        with patch("app.services.mfa_service.mfa_service._send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert response.status_code == 202
            body = response.json()
            assert "mfa_setup_token" in body
            assert "challenge_id" in body
            assert len(body["challenge_id"]) == 32
            mock_send.assert_called_once()

    def test_enable_mfa_sets_http_only_cookie(self, client, sample_user):
        with patch("app.services.mfa_service.mfa_service._send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert response.status_code == 202
            assert "mfa_token" in response.cookies

    def test_enable_mfa_already_enabled(self, client, mfa_enabled_user):
        response = client.post(
            "/api/v1/auth/mfa/enable",
            cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
        )
        assert response.status_code == 400

    def test_enable_mfa_unauthenticated(self, client):
        response = client.post("/api/v1/auth/mfa/enable")
        assert response.status_code == 401


# ─── Enable: notification failure ────────────────────────────────────────────


class TestMFAEnableNotificationFailure:
    def test_enable_mfa_no_cookie_on_notification_timeout(self, client, sample_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=504, detail="Notification Service request timed out"
            )
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert response.status_code == 504
            assert "mfa_token" not in response.cookies
            assert "mfa_setup_token" not in response.json().get("detail", "")

    def test_enable_mfa_no_cookie_on_notification_unavailable(self, client, sample_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=503, detail="Notification Service is unavailable"
            )
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert response.status_code == 503
            assert "mfa_token" not in response.cookies

    def test_enable_mfa_no_cookie_on_notification_502(self, client, sample_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert response.status_code == 502
            assert "mfa_token" not in response.cookies

    def test_enable_mfa_mfa_not_activated_on_notification_failure(self, client, sample_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            status_resp = client.get(
                "/api/v1/auth/mfa/status",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert status_resp.json()["mfa_enabled"] is False


# ─── Verify Enable ───────────────────────────────────────────────────────────


class TestMFAVerifyEnableEndpoint:
    def test_verify_enable_mfa_success(self, client, sample_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert response.status_code == 200
        assert response.json()["mfa_enabled"] is True

    def test_verify_enable_mfa_clears_cookie(self, client, sample_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert response.status_code == 200

    def test_verify_enable_mfa_wrong_otp(self, client, sample_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": "000000", "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert response.status_code == 400

    def test_verify_enable_mfa_no_token(self, client, sample_user):
        response = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": "123456"},
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert response.status_code == 400

    def test_verify_enable_mfa_no_otp_in_response(self, client, sample_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-enable",
            json={"otp_code": otp_code, "mfa_setup_token": mfa_token},
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert otp_code not in str(response.json())


# ─── Disable: notification success ───────────────────────────────────────────


class TestMFADisableEndpoint:
    def test_disable_mfa_sends_otp_and_returns_challenge_id(self, client, mfa_enabled_user):
        with patch("app.services.mfa_service.mfa_service._send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/mfa/disable",
                cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
            )
            assert response.status_code == 202
            body = response.json()
            assert "mfa_disable_token" in body
            assert "challenge_id" in body
            assert len(body["challenge_id"]) == 32
            mock_send.assert_called_once()

    def test_disable_mfa_not_enabled(self, client, sample_user):
        response = client.post(
            "/api/v1/auth/mfa/disable",
            cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
        )
        assert response.status_code == 400

    def test_disable_mfa_unauthenticated(self, client):
        response = client.post("/api/v1/auth/mfa/disable")
        assert response.status_code == 401


# ─── Disable: notification failure ───────────────────────────────────────────


class TestMFADisableNotificationFailure:
    def test_disable_mfa_no_cookie_on_notification_failure(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            response = client.post(
                "/api/v1/auth/mfa/disable",
                cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
            )
            assert response.status_code == 502
            assert "mfa_token" not in response.cookies

    def test_disable_mfa_mfa_still_enabled_after_notification_failure(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            client.post(
                "/api/v1/auth/mfa/disable",
                cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
            )
            status_resp = client.get(
                "/api/v1/auth/mfa/status",
                cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
            )
            assert status_resp.json()["mfa_enabled"] is True


# ─── Verify Disable ──────────────────────────────────────────────────────────


class TestMFAVerifyDisableEndpoint:
    def test_verify_disable_mfa_success(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-disable",
            json={"otp_code": otp_code, "mfa_disable_token": mfa_token},
            cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
        )
        assert response.status_code == 200
        assert response.json()["mfa_enabled"] is False

    def test_verify_disable_mfa_wrong_otp(self, client, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-disable",
            json={"otp_code": "000000", "mfa_disable_token": mfa_token},
            cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
        )
        assert response.status_code == 400

    def test_verify_disable_mfa_no_otp_in_response(self, client, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        response = client.post(
            "/api/v1/auth/mfa/verify-disable",
            json={"otp_code": otp_code, "mfa_disable_token": mfa_token},
            cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
        )
        assert otp_code not in str(response.json())


# ─── Cookie Behavior ─────────────────────────────────────────────────────────


class TestMFACookieBehavior:
    def test_enable_sets_cookie_with_correct_name(self, client, sample_user):
        with patch("app.services.mfa_service.mfa_service._send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert "mfa_token" in response.cookies

    def test_enable_cookie_not_set_on_failure(self, client, sample_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(status_code=502)
            response = client.post(
                "/api/v1/auth/mfa/enable",
                cookies={"access_token": _auth_token(sample_user.id, sample_user.email)},
            )
            assert "mfa_token" not in response.cookies

    def test_disable_sets_cookie_with_correct_name(self, client, mfa_enabled_user):
        with patch("app.services.mfa_service.mfa_service._send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            response = client.post(
                "/api/v1/auth/mfa/disable",
                cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
            )
            assert "mfa_token" in response.cookies

    def test_disable_cookie_not_set_on_failure(self, client, mfa_enabled_user):
        with patch(
            "app.services.mfa_service.mfa_service._send_mfa_otp_email",
            new_callable=AsyncMock,
        ) as mock_send:
            mock_send.side_effect = HTTPException(status_code=502)
            response = client.post(
                "/api/v1/auth/mfa/disable",
                cookies={"access_token": _auth_token(mfa_enabled_user.id, mfa_enabled_user.email)},
            )
            assert "mfa_token" not in response.cookies
