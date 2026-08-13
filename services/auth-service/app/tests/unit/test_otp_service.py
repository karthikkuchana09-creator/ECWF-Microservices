from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import settings
from app.services.otp_service import otp_service


def _payload(email="user@gmail.com", purpose="registration", **overrides):
    payload, code = otp_service.create_otp_payload(email, purpose)
    payload["flow_token"] = "flow-1"
    payload.update(overrides)
    return payload, code


def test_create_otp_payload_contains_hash_and_expiry():
    payload, code = otp_service.create_otp_payload("user@gmail.com", "registration")
    assert len(code) == settings.OTP_LENGTH
    assert code.isdigit()
    assert payload["otp_hash"]
    assert payload["purpose"] == "registration"
    assert payload["attempts"] == 0


def test_verify_success():
    payload, code = _payload()
    ok, _, reason = otp_service.verify(payload, "registration", code)
    assert ok is True
    assert reason == "ok"


def test_verify_invalid_code_increments_attempts():
    payload, _ = _payload()
    ok, updated, reason = otp_service.verify(payload, "registration", "000000")
    assert ok is False
    assert reason == "invalid"
    assert updated["attempts"] == 1


def test_verify_max_attempts_exhausted():
    payload, _ = _payload()
    for _ in range(settings.OTP_MAX_ATTEMPTS):
        ok, updated, reason = otp_service.verify(payload, "registration", "000000")
        payload = updated
    assert ok is False
    assert reason == "attempts_exhausted"
    assert payload["attempts"] == settings.OTP_MAX_ATTEMPTS


def test_verify_expired_otp():
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    payload, code = _payload(expires_at=past)
    ok, _, reason = otp_service.verify(payload, "registration", code)
    assert ok is False
    assert reason == "expired"


def test_verify_wrong_purpose():
    payload, code = _payload(purpose="registration")
    ok, _, reason = otp_service.verify(payload, "password_reset", code)
    assert ok is False
    assert reason == "invalid"


def test_otp_token_roundtrip_preserves_payload():
    payload, _ = _payload()
    token = otp_service.create_otp_token(payload)
    decoded = otp_service.decode_otp_token(token)
    assert decoded["flow_token"] == payload["flow_token"]
    assert decoded["email"] == payload["email"]
    assert decoded["purpose"] == payload["purpose"]
    assert decoded["otp_hash"] == payload["otp_hash"]


def test_decode_invalid_or_missing_token_returns_none():
    assert otp_service.decode_otp_token("not.a.token") is None
    assert otp_service.decode_otp_token(None) is None
    assert otp_service.decode_otp_token("") is None
