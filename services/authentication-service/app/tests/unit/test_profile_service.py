import pytest

from app.core.security import hash_password, verify_password
from app.repositories.user_repository import user_repository
from app.schemas.user import ProfileUpdateRequest
from app.services.profile_service import profile_service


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
    return user_repository.get_by_email(db, email)


def test_get_profile_returns_own_profile(db_session):
    user = _create_user(db_session)
    profile = profile_service.get_profile(db_session, user.id)

    assert profile.id == user.id
    assert profile.email == "user@gmail.com"
    assert profile.full_name == "John Doe"
    assert profile.account_type == "individual"
    assert profile.role == "individual_user"
    assert profile.status == "active"
    assert profile.is_email_verified is True
    assert profile.created_at is not None
    assert not hasattr(profile, "password_hash")


def test_get_profile_not_found(db_session):
    with pytest.raises(ValueError, match="User not found"):
        profile_service.get_profile(db_session, 999999)


def test_update_profile_full_name(db_session):
    user = _create_user(db_session)
    profile = profile_service.update_profile(
        db_session, user.id, ProfileUpdateRequest(full_name="Jane Doe")
    )

    assert profile.full_name == "Jane Doe"
    assert profile.email == "user@gmail.com"
    assert profile.account_type == "individual"
    assert profile.role == "individual_user"

    updated = user_repository.get_by_id(db_session, user.id)
    assert updated.full_name == "Jane Doe"


def test_update_profile_empty_full_name_rejected(db_session):
    user = _create_user(db_session)
    with pytest.raises(ValueError, match="cannot be empty"):
        profile_service.update_profile(db_session, user.id, ProfileUpdateRequest(full_name="  "))


def test_update_profile_noop_when_nothing_provided(db_session):
    user = _create_user(db_session)
    profile = profile_service.update_profile(db_session, user.id, ProfileUpdateRequest())
    assert profile.full_name == "John Doe"


def test_update_profile_not_found(db_session):
    with pytest.raises(ValueError, match="User not found"):
        profile_service.update_profile(db_session, 999999, ProfileUpdateRequest(full_name="Jane Doe"))


def test_change_password_success(db_session):
    user = _create_user(db_session)
    profile_service.change_password(
        db_session, user.id, "Str0ng@Pass", "New@Pass123", "New@Pass123"
    )

    updated = user_repository.get_by_id(db_session, user.id)
    assert verify_password("New@Pass123", updated.password_hash) is True
    assert verify_password("Str0ng@Pass", updated.password_hash) is False


def test_change_password_wrong_current_rejected(db_session):
    user = _create_user(db_session)
    with pytest.raises(ValueError, match="Current password is incorrect"):
        profile_service.change_password(db_session, user.id, "Wrong@Pass", "New@Pass123", "New@Pass123")


def test_change_password_mismatch_rejected(db_session):
    user = _create_user(db_session)
    with pytest.raises(ValueError, match="Passwords do not match"):
        profile_service.change_password(db_session, user.id, "Str0ng@Pass", "New@Pass123", "Different@123")


def test_change_password_weak_new_password_rejected(db_session):
    user = _create_user(db_session)
    with pytest.raises(ValueError):
        profile_service.change_password(db_session, user.id, "Str0ng@Pass", "weak", "weak")
