from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.dependencies.database import get_db
from app.schemas.membership.membership import (
    MembershipListResponse,
    MembershipOnboardingUpdateRequest,
    MembershipResponse,
)
from app.services.membership.membership_service import MembershipService

router = APIRouter()


@router.get(
    "",
    response_model=MembershipListResponse,
    summary="List Tenant Memberships",
    description="Returns the memberships for a tenant. Membership status reflects the "
    "onboarding state (pending_onboarding, active, inactive).",
    responses={
        status.HTTP_400_BAD_REQUEST: {"description": "tenant_id is required"},
    },
)
def list_memberships(
    tenant_id: int,
    db: Session = Depends(get_db),
):
    if not tenant_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="tenant_id is required",
        )
    service = MembershipService(db)
    return service.list_by_tenant(tenant_id)


@router.patch(
    "/{membership_id}/onboarding",
    response_model=MembershipResponse,
    summary="Complete Membership Onboarding",
    description="Completes the additional employee details (employee ID, department, "
    "designation, manager, joining date, location) for a membership. "
    "Completing these details transitions the membership from pending_onboarding to active.",
    responses={
        status.HTTP_404_NOT_FOUND: {"description": "Membership not found"},
        status.HTTP_400_BAD_REQUEST: {
            "description": "Invalid details or membership is inactive"
        },
    },
)
def complete_membership_onboarding(
    membership_id: int,
    request: MembershipOnboardingUpdateRequest,
    tenant_id: int,
    db: Session = Depends(get_db),
):
    service = MembershipService(db)
    try:
        return service.complete_onboarding(membership_id, tenant_id, request)
    except HTTPException:
        raise
