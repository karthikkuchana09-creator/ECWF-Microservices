import pytest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, AsyncMock, MagicMock
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.models.base import Base
from app.models.user import User
from app.services.mfa_service import mfa_service, MFAService, MFAError
from app.core.config import settings
from app.core.enums import OTPPurpose
from app.core.security import hash_password
from app.core.otp_security import generate_otp, hash_otp, verify_otp

from jose import jwt
from fastapi import HTTPException


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    session = SessionLocal()
    yield session
    session.close()
    engine.dispose()


@pytest.fixture()
def sample_user(db_session):
    user = User(
        email="mfa_test@example.com",
        password_hash=hash_password("Test@1234"),
        full_name="MFA Test User",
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
        email="mfa_enabled@example.com",
        password_hash=hash_password("Test@1234"),
        full_name="MFA Enabled User",
        account_type="individual",
        role="individual_user",
        status="active",
        mfa_enabled=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


# ─── OTP Generation Security ────────────────────────────────────────────────


class TestOTPGenerationSecurity:
    def test_otp_is_numeric(self):
        _, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert otp_code.isdigit()

    def test_otp_length_matches_config(self):
        _, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert len(otp_code) == settings.MFA_OTP_LENGTH

    def test_otp_uses_secrets_module(self):
        with patch("app.core.otp_security.secrets") as mock_secrets:
            mock_fn = MagicMock(return_value="0")
            mock_secrets.choice = mock_fn
            otp = generate_otp(6)
            assert otp == "000000"
            assert mock_fn.call_count == 6

    def test_otp_is_hashed_not_stored_plaintext(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert payload["otp_hash"] != otp_code
        assert verify_otp(otp_code, payload["otp_hash"])

    def test_otp_not_stored_in_database(self):
        _, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert len(otp_code) > 0
        assert "otp" not in str(
            getattr(User, "__table__", {})
        )

    def test_otp_not_in_token_payload(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        token = mfa_service.create_mfa_token(payload)
        decoded = mfa_service.decode_mfa_token(token)
        assert "otp" not in decoded
        assert "otp_code" not in decoded
        assert "otp_hash" in decoded

    def test_otp_not_in_api_response(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        token = mfa_service.create_mfa_token(payload)
        decoded = mfa_service.decode_mfa_token(token)
        assert otp_code not in str(decoded)


# ─── Challenge Structure ─────────────────────────────────────────────────────


class TestChallengeStructure:
    def test_challenge_id_is_hex(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert len(payload["challenge_id"]) == 32
        int(payload["challenge_id"], 16)

    def test_challenge_id_is_unique_per_call(self):
        p1, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        p2, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert p1["challenge_id"] != p2["challenge_id"]

    def test_challenge_id_in_token(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        token = mfa_service.create_mfa_token(payload)
        decoded = mfa_service.decode_mfa_token(token)
        assert decoded["challenge_id"] == payload["challenge_id"]

    def test_user_identity_in_payload(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            42, "user@example.com", OTPPurpose.MFA_SETUP
        )
        assert payload["user_id"] == 42
        assert payload["email"] == "user@example.com"

    def test_expiration_in_payload(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        expires_at = datetime.fromisoformat(payload["expires_at"])
        assert expires_at > datetime.now(timezone.utc)

    def test_purpose_in_payload(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert payload["purpose"] == OTPPurpose.MFA_VERIFICATION


# ─── JWT Token Purpose ───────────────────────────────────────────────────────


class TestMFATokenPurpose:
    def test_jwt_claim_purpose_is_mfa_verification(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        token = mfa_service.create_mfa_token(payload)
        claims = jwt.decode(
            token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
        )
        assert claims["purpose"] == "mfa_verification"

    def test_jwt_claim_type_is_mfa(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        token = mfa_service.create_mfa_token(payload)
        claims = jwt.decode(
            token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
        )
        assert claims["type"] == "mfa"

    def test_decode_rejects_wrong_purpose(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        claims = {
            "sub": str(payload["user_id"]),
            "type": "mfa",
            "purpose": "wrong_purpose",
            "data": mfa_service.create_mfa_token(payload).split(".")[1],
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        }
        bad_token = jwt.encode(
            claims, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
        )
        result = mfa_service.decode_mfa_token(bad_token)
        assert result is None

    def test_decode_rejects_non_mfa_type(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        claims = {
            "sub": str(payload["user_id"]),
            "type": "access",
            "purpose": "mfa_verification",
            "data": mfa_service.create_mfa_token(payload).split(".")[1],
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        }
        bad_token = jwt.encode(
            claims, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM
        )
        result = mfa_service.decode_mfa_token(bad_token)
        assert result is None

    def test_decode_invalid_token(self):
        assert mfa_service.decode_mfa_token("invalid_token") is None

    def test_decode_none_token(self):
        assert mfa_service.decode_mfa_token(None) is None

    def test_create_and_decode_roundtrip(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        token = mfa_service.create_mfa_token(payload)
        decoded = mfa_service.decode_mfa_token(token)
        assert decoded is not None
        assert decoded["user_id"] == 1
        assert decoded["email"] == "test@example.com"
        assert decoded["purpose"] == OTPPurpose.MFA_VERIFICATION
        assert decoded["challenge_id"] == payload["challenge_id"]


# ─── Expiry ──────────────────────────────────────────────────────────────────


class TestMFAOTPExpiry:
    def test_valid_otp_succeeds(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        success, _, status = mfa_service.verify_mfa_otp(payload, otp_code)
        assert success is True
        assert status == "ok"

    def test_expired_otp_fails(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        payload["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        ).isoformat()
        success, _, status = mfa_service.verify_mfa_otp(payload, otp_code)
        assert success is False
        assert status == "expired"


# ─── Attempts ────────────────────────────────────────────────────────────────


class TestMFAOTPAttempts:
    def test_invalid_otp_increments_attempts(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        success, updated, status = mfa_service.verify_mfa_otp(payload, "000000")
        assert success is False
        assert updated["attempts"] == 1

    def test_max_attempts_exhausted(self):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        payload["attempts"] = settings.MFA_OTP_MAX_ATTEMPTS
        success, _, status = mfa_service.verify_mfa_otp(payload, otp_code)
        assert success is False
        assert status == "attempts_exhausted"

    def test_empty_payload_returns_invalid(self):
        success, _, status = mfa_service.verify_mfa_otp({}, "123456")
        assert success is False
        assert status == "invalid"


# ─── Resend Logic ────────────────────────────────────────────────────────────


class TestMFAResend:
    def test_can_resend_initially(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        assert mfa_service.can_resend(payload) is True

    def test_can_resend_after_cooldown(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        payload["last_resend_at"] = (
            datetime.now(timezone.utc)
            - timedelta(seconds=settings.MFA_OTP_RESEND_COOLDOWN_SECONDS + 1)
        ).isoformat()
        assert mfa_service.can_resend(payload) is True

    def test_cannot_resend_during_cooldown(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        payload["last_resend_at"] = datetime.now(timezone.utc).isoformat()
        assert mfa_service.can_resend(payload) is False

    def test_cannot_resend_after_max_resends(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        payload["resends"] = settings.MFA_OTP_MAX_RESENDS
        assert mfa_service.can_resend(payload) is False

    def test_increment_resend(self):
        payload, _ = mfa_service.create_mfa_otp_payload(
            1, "test@example.com", OTPPurpose.MFA_SETUP
        )
        updated = mfa_service.increment_resend(payload)
        assert updated["resends"] == 1
        assert updated["last_resend_at"] is not None
        assert updated["attempts"] == 0


# ─── Enable/Disable DB Toggle ───────────────────────────────────────────────


class TestMFAEnableDisable:
    def test_enable_mfa(self, db_session, sample_user):
        result = mfa_service.enable_mfa(db_session, sample_user.id)
        assert result is True
        assert mfa_service.is_mfa_enabled(db_session, sample_user.id) is True

    def test_disable_mfa_with_correct_password(self, db_session, mfa_enabled_user):
        success, message = mfa_service.disable_mfa(
            db_session, mfa_enabled_user.id, "Test@1234"
        )
        assert success is True
        assert mfa_service.is_mfa_enabled(db_session, mfa_enabled_user.id) is False

    def test_disable_mfa_with_wrong_password(self, db_session, mfa_enabled_user):
        success, message = mfa_service.disable_mfa(
            db_session, mfa_enabled_user.id, "WrongPass@1"
        )
        assert success is False
        assert "Invalid password" in message

    def test_disable_mfa_nonexistent_user(self, db_session):
        success, message = mfa_service.disable_mfa(db_session, 99999, "Test@1234")
        assert success is False
        assert "User not found" in message


# ─── Status Check ────────────────────────────────────────────────────────────


class TestMFAStatusCheck:
    def test_mfa_disabled_by_default(self, db_session, sample_user):
        assert mfa_service.is_mfa_enabled(db_session, sample_user.id) is False

    def test_mfa_enabled_returns_true(self, db_session, mfa_enabled_user):
        assert mfa_service.is_mfa_enabled(db_session, mfa_enabled_user.id) is True

    def test_nonexistent_user_returns_false(self, db_session):
        assert mfa_service.is_mfa_enabled(db_session, 99999) is False


# ─── Enable Flow (2-step) ───────────────────────────────────────────────────


class TestMFAEnableFlow:
    @pytest.mark.asyncio
    async def test_start_enable_mfa(self, db_session, sample_user):
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.start_enable_mfa(db_session, sample_user.id)
            assert "mfa_setup_token" in result
            assert "challenge_id" in result
            assert len(result["challenge_id"]) == 32
            mock_send.assert_called_once()

    @pytest.mark.asyncio
    async def test_start_enable_mfa_already_enabled(self, db_session, mfa_enabled_user):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.start_enable_mfa(db_session, mfa_enabled_user.id)
        assert exc_info.value.status_code == 400
        assert "already enabled" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_start_enable_mfa_nonexistent_user(self, db_session):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.start_enable_mfa(db_session, 99999)
        assert exc_info.value.status_code == 404

    @pytest.mark.asyncio
    async def test_start_enable_mfa_notification_failure_raises(self, db_session, sample_user):
        with patch.object(
            mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            with pytest.raises(HTTPException) as exc_info:
                await mfa_service.start_enable_mfa(db_session, sample_user.id)
            assert exc_info.value.status_code == 502
            assert mfa_service.is_mfa_enabled(db_session, sample_user.id) is False

    def test_complete_enable_mfa(self, db_session, sample_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        result = mfa_service.complete_enable_mfa(
            db_session, sample_user.id, otp_code, mfa_setup_token=mfa_token
        )
        assert result["mfa_enabled"] is True
        assert mfa_service.is_mfa_enabled(db_session, sample_user.id) is True

    def test_complete_enable_mfa_wrong_otp(self, db_session, sample_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_enable_mfa(
                db_session, sample_user.id, "000000", mfa_setup_token=mfa_token
            )
        assert exc_info.value.status_code == 400
        assert mfa_service.is_mfa_enabled(db_session, sample_user.id) is False

    def test_complete_enable_mfa_no_token(self, db_session, sample_user):
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_enable_mfa(db_session, sample_user.id, "123456")
        assert exc_info.value.status_code == 400

    def test_complete_enable_mfa_wrong_user(self, db_session, sample_user, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_enable_mfa(
                db_session, sample_user.id, otp_code, mfa_setup_token=mfa_token
            )
        assert exc_info.value.status_code == 403

    def test_complete_enable_mfa_wrong_flow_type(self, db_session, sample_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_enable_mfa(
                db_session, sample_user.id, otp_code, mfa_setup_token=mfa_token
            )
        assert exc_info.value.status_code == 400


# ─── Disable Flow (2-step) ──────────────────────────────────────────────────


class TestMFADisableFlow:
    @pytest.mark.asyncio
    async def test_start_disable_mfa(self, db_session, mfa_enabled_user):
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.start_disable_mfa(db_session, mfa_enabled_user.id)
            assert "mfa_disable_token" in result
            assert "challenge_id" in result
            assert len(result["challenge_id"]) == 32
            mock_send.assert_called_once()

    @pytest.mark.asyncio
    async def test_start_disable_mfa_not_enabled(self, db_session, sample_user):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.start_disable_mfa(db_session, sample_user.id)
        assert exc_info.value.status_code == 400
        assert "not enabled" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_start_disable_mfa_notification_failure_raises(self, db_session, mfa_enabled_user):
        with patch.object(
            mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            with pytest.raises(HTTPException) as exc_info:
                await mfa_service.start_disable_mfa(db_session, mfa_enabled_user.id)
            assert exc_info.value.status_code == 502
            assert mfa_service.is_mfa_enabled(db_session, mfa_enabled_user.id) is True

    def test_complete_disable_mfa(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        result = mfa_service.complete_disable_mfa(
            db_session, mfa_enabled_user.id, otp_code, mfa_disable_token=mfa_token
        )
        assert result["mfa_enabled"] is False
        assert mfa_service.is_mfa_enabled(db_session, mfa_enabled_user.id) is False

    def test_complete_disable_mfa_wrong_otp(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_disable_mfa(
                db_session, mfa_enabled_user.id, "000000", mfa_disable_token=mfa_token
            )
        assert exc_info.value.status_code == 400
        assert mfa_service.is_mfa_enabled(db_session, mfa_enabled_user.id) is True

    def test_complete_disable_mfa_no_token(self, db_session, mfa_enabled_user):
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_disable_mfa(db_session, mfa_enabled_user.id, "123456")
        assert exc_info.value.status_code == 400

    def test_complete_disable_mfa_wrong_user(self, db_session, mfa_enabled_user, sample_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            sample_user.id, sample_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_disable_mfa(
                db_session, mfa_enabled_user.id, otp_code, mfa_disable_token=mfa_token
            )
        assert exc_info.value.status_code == 403

    def test_complete_disable_mfa_wrong_flow_type(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.complete_disable_mfa(
                db_session, mfa_enabled_user.id, otp_code, mfa_disable_token=mfa_token
            )
        assert exc_info.value.status_code == 400


# ─── MFA Login Flow ─────────────────────────────────────────────────────────


class TestMFALoginStart:
    @pytest.mark.asyncio
    async def test_start_mfa_login_sends_otp(self, db_session, mfa_enabled_user):
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.start_mfa_login(
                db_session, mfa_enabled_user.id, mfa_enabled_user.email
            )
            assert "mfa_token" in result
            assert "challenge_id" in result
            assert len(result["challenge_id"]) == 32
            mock_send.assert_called_once()

    @pytest.mark.asyncio
    async def test_start_mfa_login_flow_type_is_login(self, db_session, mfa_enabled_user):
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.start_mfa_login(
                db_session, mfa_enabled_user.id, mfa_enabled_user.email
            )
            decoded = mfa_service.decode_mfa_token(result["mfa_token"])
            assert decoded["flow_type"] == OTPPurpose.MFA_LOGIN

    @pytest.mark.asyncio
    async def test_start_mfa_login_not_enabled(self, db_session, sample_user):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.start_mfa_login(
                db_session, sample_user.id, sample_user.email
            )
        assert exc_info.value.status_code == 400
        assert "not enabled" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_start_mfa_login_nonexistent_user(self, db_session):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.start_mfa_login(db_session, 99999, "x@x.com")
        assert exc_info.value.status_code == 404

    @pytest.mark.asyncio
    async def test_start_mfa_login_no_tokens_issued(self, db_session, mfa_enabled_user):
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.start_mfa_login(
                db_session, mfa_enabled_user.id, mfa_enabled_user.email
            )
            assert "access_token" not in result
            assert "refresh_token" not in result


class TestMFALoginVerify:
    def test_verify_mfa_login_success(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        result = mfa_service.verify_mfa_login(
            db_session, otp_code, mfa_token_body=mfa_token
        )
        assert result["user_id"] == mfa_enabled_user.id
        assert result["email"] == mfa_enabled_user.email
        assert result["role"] == mfa_enabled_user.role

    def test_verify_mfa_login_wrong_otp(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.verify_mfa_login(
                db_session, "000000", mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 400

    def test_verify_mfa_login_expired_otp(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["expires_at"] = (
            datetime.now(timezone.utc) - timedelta(minutes=1)
        ).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.verify_mfa_login(
                db_session, otp_code, mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 400
        assert "expired" in str(exc_info.value)

    def test_verify_mfa_login_max_attempts(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["attempts"] = settings.MFA_OTP_MAX_ATTEMPTS
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.verify_mfa_login(
                db_session, otp_code, mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 429

    def test_verify_mfa_login_no_token(self, db_session, mfa_enabled_user):
        with pytest.raises(MFAError) as exc_info:
            mfa_service.verify_mfa_login(db_session, "123456")
        assert exc_info.value.status_code == 400

    def test_verify_mfa_login_invalid_token(self, db_session, mfa_enabled_user):
        with pytest.raises(MFAError) as exc_info:
            mfa_service.verify_mfa_login(
                db_session, "123456", mfa_token_body="garbage"
            )
        assert exc_info.value.status_code == 400

    def test_verify_mfa_login_wrong_flow_type(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            mfa_service.verify_mfa_login(
                db_session, otp_code, mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 400
        assert "purpose" in str(exc_info.value)

    def test_verify_mfa_login_from_cookie(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        result = mfa_service.verify_mfa_login(
            db_session, otp_code, mfa_token_cookie=mfa_token
        )
        assert result["user_id"] == mfa_enabled_user.id

    def test_verify_mfa_login_no_otp_in_result(self, db_session, mfa_enabled_user):
        payload, otp_code = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        result = mfa_service.verify_mfa_login(
            db_session, otp_code, mfa_token_body=mfa_token
        )
        assert "otp" not in result
        assert "otp_code" not in result
        assert "otp_hash" not in result


class TestMFALoginResend:
    @pytest.mark.asyncio
    async def test_resend_mfa_login_success(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
            assert "mfa_token" in result
            assert "challenge_id" in result
            mock_send.assert_called_once()

    @pytest.mark.asyncio
    async def test_resend_mfa_login_generates_new_challenge(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        old_challenge = payload["challenge_id"]
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
            assert result["challenge_id"] != old_challenge

    @pytest.mark.asyncio
    async def test_resend_mfa_login_no_token(self, db_session, mfa_enabled_user):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.resend_mfa_login(db_session)
        assert exc_info.value.status_code == 400

    @pytest.mark.asyncio
    async def test_resend_mfa_login_invalid_token(self, db_session, mfa_enabled_user):
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.resend_mfa_login(
                db_session, mfa_token_body="garbage"
            )
        assert exc_info.value.status_code == 400

    @pytest.mark.asyncio
    async def test_resend_mfa_login_wrong_flow_type(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_SETUP
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 400

    @pytest.mark.asyncio
    async def test_resend_mfa_login_cooldown(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["last_resend_at"] = datetime.now(timezone.utc).isoformat()
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 429

    @pytest.mark.asyncio
    async def test_resend_mfa_login_max_resends(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        payload["resends"] = settings.MFA_OTP_MAX_RESENDS
        mfa_token = mfa_service.create_mfa_token(payload)
        with pytest.raises(MFAError) as exc_info:
            await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
        assert exc_info.value.status_code == 429

    @pytest.mark.asyncio
    async def test_resend_mfa_login_no_tokens_issued(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
            assert "access_token" not in result
            assert "refresh_token" not in result

    @pytest.mark.asyncio
    async def test_resend_mfa_login_no_otp_in_response(self, db_session, mfa_enabled_user):
        payload, _ = mfa_service.create_mfa_otp_payload(
            mfa_enabled_user.id, mfa_enabled_user.email, OTPPurpose.MFA_LOGIN
        )
        mfa_token = mfa_service.create_mfa_token(payload)
        with patch.object(mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = None
            result = await mfa_service.resend_mfa_login(
                db_session, mfa_token_body=mfa_token
            )
            assert "otp" not in str(result)
            assert "otp_code" not in str(result)


class TestMFALoginNotActivated:
    @pytest.mark.asyncio
    async def test_mfa_not_activated_on_failed_notification(self, db_session, mfa_enabled_user):
        with patch.object(
            mfa_service, "_send_mfa_otp_email", new_callable=AsyncMock
        ) as mock_send:
            mock_send.side_effect = HTTPException(
                status_code=502, detail="Notification Service failed"
            )
            with pytest.raises(HTTPException) as exc_info:
                await mfa_service.start_mfa_login(
                    db_session, mfa_enabled_user.id, mfa_enabled_user.email
                )
            assert exc_info.value.status_code == 502
            assert mfa_service.is_mfa_enabled(db_session, mfa_enabled_user.id) is True
