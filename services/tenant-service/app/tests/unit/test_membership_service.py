import pytest
from fastapi import HTTPException

from app.models.membership.membership import Membership
from app.repositories.membership.membership_repository import MembershipRepository
from app.schemas.membership.membership import (
    MembershipCreateRequest,
    MembershipOnboardingUpdateRequest,
)
from app.services.membership.membership_service import MembershipService


def _make_service(db):
    return MembershipService(db)


def _seed_membership(db, **overrides):
    membership = Membership(
        tenant_id=overrides.pop("tenant_id", 1),
        organization_id=overrides.pop("organization_id", 10),
        user_id=overrides.pop("user_id", 100),
        role_code=overrides.pop("role_code", "tenant_user"),
        status=overrides.pop("status", "pending_onboarding"),
    )
    return MembershipRepository(db).create(membership)


# ---------------------------------------------------------------------------
# create
# ---------------------------------------------------------------------------

def test_create_membership_requires_ids(db_session):
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.create(MembershipCreateRequest(tenant_id=0, organization_id=0, user_id=0))
    assert exc_info.value.status_code == 400
    assert "required" in exc_info.value.detail


def test_create_membership_creates_pending_onboarding(db_session):
    service = _make_service(db_session)
    result = service.create(
        MembershipCreateRequest(tenant_id=1, organization_id=10, user_id=100)
    )

    assert result.tenant_id == 1
    assert result.organization_id == 10
    assert result.user_id == 100
    assert result.role_code == "tenant_user"
    assert result.status == "pending_onboarding"

    stored = db_session.query(Membership).filter_by(id=result.id).first()
    assert stored is not None
    assert stored.status == "pending_onboarding"


def test_create_membership_honors_custom_role_and_status(db_session):
    service = _make_service(db_session)
    result = service.create(
        MembershipCreateRequest(
            tenant_id=1,
            organization_id=10,
            user_id=100,
            role_code="tenant_user",
            status="active",
        )
    )
    assert result.role_code == "tenant_user"
    assert result.status == "active"


def test_create_membership_is_idempotent_by_user_and_tenant(db_session):
    service = _make_service(db_session)
    request = MembershipCreateRequest(tenant_id=1, organization_id=10, user_id=100)

    first = service.create(request)
    second = service.create(request)

    assert first.id == second.id
    assert db_session.query(Membership).count() == 1


def test_create_membership_allows_same_user_in_different_tenant(db_session):
    service = _make_service(db_session)
    service.create(MembershipCreateRequest(tenant_id=1, organization_id=10, user_id=100))
    result = service.create(
        MembershipCreateRequest(tenant_id=2, organization_id=20, user_id=100)
    )
    assert result.id != 1
    assert result.tenant_id == 2


# ---------------------------------------------------------------------------
# list_by_tenant
# ---------------------------------------------------------------------------

def test_list_by_tenant_returns_only_that_tenant(db_session):
    _seed_membership(db_session, tenant_id=1, user_id=100)
    _seed_membership(db_session, tenant_id=1, user_id=101)
    _seed_membership(db_session, tenant_id=2, user_id=200)

    service = _make_service(db_session)
    result = service.list_by_tenant(1)

    assert result.total == 2
    assert {m.user_id for m in result.memberships} == {100, 101}


def test_list_by_tenant_empty(db_session):
    service = _make_service(db_session)
    result = service.list_by_tenant(99)
    assert result.total == 0
    assert result.memberships == []


# ---------------------------------------------------------------------------
# complete_onboarding
# ---------------------------------------------------------------------------

def _onboard_payload(**overrides):
    data = {
        "employee_id": "EMP-001",
        "department": "Engineering",
        "designation": "Software Engineer",
        "manager": "Jane Admin",
        "joining_date": "2026-08-01",
        "location": "Bengaluru",
    }
    data.update(overrides)
    return MembershipOnboardingUpdateRequest(**data)


def test_complete_onboarding_activates_membership(db_session):
    membership = _seed_membership(db_session)
    service = _make_service(db_session)

    result = service.complete_onboarding(membership.id, 1, _onboard_payload())

    assert result.status == "active"
    assert result.employee_id == "EMP-001"
    assert result.department == "Engineering"
    assert result.designation == "Software Engineer"
    assert result.manager == "Jane Admin"
    assert str(result.joining_date) == "2026-08-01"
    assert result.location == "Bengaluru"

    stored = db_session.query(Membership).filter_by(id=membership.id).first()
    assert stored.status == "active"
    assert stored.employee_id == "EMP-001"


def test_complete_onboarding_unknown_membership_returns_404(db_session):
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.complete_onboarding(999999, 1, _onboard_payload())
    assert exc_info.value.status_code == 404
    assert "not found" in exc_info.value.detail


def test_complete_onboarding_scoped_to_tenant(db_session):
    membership = _seed_membership(db_session, tenant_id=1)
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.complete_onboarding(membership.id, 99, _onboard_payload())
    assert exc_info.value.status_code == 404


def test_complete_onboarding_no_fields_returns_400(db_session):
    membership = _seed_membership(db_session)
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.complete_onboarding(membership.id, 1, MembershipOnboardingUpdateRequest())
    assert exc_info.value.status_code == 400
    assert "No fields" in exc_info.value.detail


def test_complete_onboarding_rejects_empty_string_fields(db_session):
    membership = _seed_membership(db_session)
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.complete_onboarding(membership.id, 1, _onboard_payload(employee_id="  "))
    assert exc_info.value.status_code == 400
    assert "employee_id cannot be empty" in exc_info.value.detail


def test_complete_onboarding_rejects_inactive_membership(db_session):
    membership = _seed_membership(db_session, status="inactive")
    service = _make_service(db_session)
    with pytest.raises(HTTPException) as exc_info:
        service.complete_onboarding(membership.id, 1, _onboard_payload())
    assert exc_info.value.status_code == 400
    assert "inactive" in exc_info.value.detail


def test_complete_onboarding_strips_whitespace(db_session):
    membership = _seed_membership(db_session)
    service = _make_service(db_session)
    result = service.complete_onboarding(
        membership.id, 1, _onboard_payload(department="  Engineering  ")
    )
    assert result.department == "Engineering"


def test_complete_onboarding_partial_fields(db_session):
    membership = _seed_membership(db_session)
    service = _make_service(db_session)
    result = service.complete_onboarding(
        membership.id, 1, MembershipOnboardingUpdateRequest(employee_id="EMP-002")
    )
    assert result.status == "active"
    assert result.employee_id == "EMP-002"
    assert result.department is None
