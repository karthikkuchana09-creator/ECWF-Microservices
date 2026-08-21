import pytest

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_token,
    validate_password_policy,
)


def test_password_hash_roundtrip():
    hashed = hash_password("Str0ng@Pass")
    assert hashed != "Str0ng@Pass"
    assert verify_password("Str0ng@Pass", hashed) is True
    assert verify_password("Wrong@Pass", hashed) is False


def test_hash_is_salted():
    assert hash_password("Str0ng@Pass") != hash_password("Str0ng@Pass")


def test_access_token_creation_and_decode():
    token = create_access_token(data={"sub": "1", "email": "user@gmail.com", "role": "individual_user"})
    payload = decode_token(token)
    assert payload["type"] == "access"
    assert payload["sub"] == "1"
    assert payload["role"] == "individual_user"


def test_refresh_token_contains_jti():
    token = create_refresh_token(data={"sub": "1"}, jti="known-jti")
    payload = decode_token(token)
    assert payload["type"] == "refresh"
    assert payload["jti"] == "known-jti"


def test_refresh_token_generates_jti_when_missing():
    token = create_refresh_token(data={"sub": "1"})
    payload = decode_token(token)
    assert payload.get("jti")


def test_decode_invalid_token_raises():
    with pytest.raises(ValueError):
        decode_token("not.a.jwt.token")


def test_token_hash_is_deterministic():
    assert hash_token("abc") == hash_token("abc")
    assert hash_token("abc") != hash_token("abd")


def test_password_policy_detects_uppercase_lowercase_digit_special():
    valid, errors = validate_password_policy("Str0ng@Pass")
    assert valid is True
    valid, errors = validate_password_policy("strongpass")
    assert valid is False
