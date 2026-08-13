import pytest

from app.core.security import hash_password, decode_token
from app.repositories.user_repository import user_repository
from app.repositories.refresh_token_repository import refresh_token_repository
from app.services.auth_service import auth_service
from app.services.token_service import token_service


def _create_user(db, email="user@gmail.com", password="Str0ng@Pass"):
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
    return email, password


def test_login_success_returns_tokens_and_persists_refresh(db_session):
    email, password = _create_user(db_session)
    result = auth_service.login(db_session, email, password)
    assert result.access_token
    assert result.refresh_token
    assert result.token_type == "bearer"
    assert result.user.email == email

    jti = decode_token(result.refresh_token)["jti"]
    record = refresh_token_repository.get_by_jti(db_session, jti)
    assert record is not None
    assert record.revoked is False


def test_login_invalid_password_rejected(db_session):
    email, _ = _create_user(db_session)
    with pytest.raises(ValueError, match="Invalid email or password"):
        auth_service.login(db_session, email, "Wrong@Pass")


def test_login_unknown_email_rejected(db_session):
    with pytest.raises(ValueError, match="Invalid email or password"):
        auth_service.login(db_session, "ghost@company.com", "Str0ng@Pass")


def test_refresh_token_rotation_revokes_old_token(db_session):
    email, password = _create_user(db_session)
    login_result = auth_service.login(db_session, email, password)
    old_jti = decode_token(login_result.refresh_token)["jti"]

    new_tokens = auth_service.refresh_token(db_session, login_result.refresh_token)
    assert new_tokens["access_token"]
    assert new_tokens["refresh_token"] != login_result.refresh_token

    assert refresh_token_repository.get_by_jti(db_session, old_jti).revoked is True
    new_jti = decode_token(new_tokens["refresh_token"])["jti"]
    assert refresh_token_repository.get_by_jti(db_session, new_jti).revoked is False


def test_refresh_with_revoked_token_rejected(db_session):
    email, password = _create_user(db_session)
    login_result = auth_service.login(db_session, email, password)
    auth_service.logout(db_session, login_result.refresh_token)

    with pytest.raises(ValueError, match="revoked"):
        auth_service.refresh_token(db_session, login_result.refresh_token)


def test_refresh_with_garbage_token_rejected(db_session):
    with pytest.raises(ValueError, match="Invalid refresh token"):
        auth_service.refresh_token(db_session, "not.a.jwt")


def test_logout_revokes_refresh_token(db_session):
    email, password = _create_user(db_session)
    login_result = auth_service.login(db_session, email, password)
    result = auth_service.logout(db_session, login_result.refresh_token)
    assert result.message == "Logged out successfully"

    jti = decode_token(login_result.refresh_token)["jti"]
    assert refresh_token_repository.get_by_jti(db_session, jti).revoked is True


def test_revoke_all_user_tokens(db_session):
    email, password = _create_user(db_session)
    login_result = auth_service.login(db_session, email, password)
    count = token_service.revoke_all_user_tokens(db_session, login_result.user.id)
    assert count >= 1
    assert token_service.is_token_valid(db_session, login_result.refresh_token) is False


def test_is_token_valid(db_session):
    email, password = _create_user(db_session)
    login_result = auth_service.login(db_session, email, password)
    assert token_service.is_token_valid(db_session, login_result.refresh_token) is True
    assert token_service.is_token_valid(db_session, "garbage") is False
    assert token_service.is_token_valid(db_session, "") is False
