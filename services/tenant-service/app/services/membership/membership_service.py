from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.membership.membership import Membership
from app.repositories.membership.membership_repository import MembershipRepository
from app.schemas.membership.membership import (
    MembershipCreateRequest,
    MembershipListResponse,
    MembershipOnboardingUpdateRequest,
    MembershipResponse,
)

ACTIVE = "active"
INACTIVE = "inactive"
PENDING_ONBOARDING = "pending_onboarding"

EMPLOYEE_DETAIL_FIELDS = (
    "employee_id",
    "department",
    "designation",
    "manager",
    "joining_date",
    "location",
)


class MembershipService:
    def __init__(self, db: Session):
        self.db = db
        self.repo = MembershipRepository(db)

    @staticmethod
    def _to_response(membership: Membership) -> MembershipResponse:
        return MembershipResponse(
            id=membership.id,
            tenant_id=membership.tenant_id,
            organization_id=membership.organization_id,
            user_id=membership.user_id,
            role_code=membership.role_code,
            status=membership.status,
            employee_id=membership.employee_id,
            department=membership.department,
            designation=membership.designation,
            manager=membership.manager,
            joining_date=membership.joining_date,
            location=membership.location,
            created_at=membership.created_at,
            updated_at=membership.updated_at,
        )

    def create(self, request: MembershipCreateRequest) -> MembershipResponse:
        if not request.tenant_id or not request.organization_id or not request.user_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="tenant_id, organization_id and user_id are required",
            )

        existing = self.repo.get_by_user_and_tenant(request.user_id, request.tenant_id)
        if existing:
            return self._to_response(existing)

        membership = Membership(
            tenant_id=request.tenant_id,
            organization_id=request.organization_id,
            user_id=request.user_id,
            role_code=request.role_code or "tenant_user",
            status=request.status or PENDING_ONBOARDING,
        )
        membership = self.repo.create(membership)
        return self._to_response(membership)

    def list_by_tenant(self, tenant_id: int) -> MembershipListResponse:
        memberships = self.repo.list_by_tenant(tenant_id)
        return MembershipListResponse(
            memberships=[self._to_response(m) for m in memberships],
            total=len(memberships),
        )

    def complete_onboarding(
        self, membership_id: int, tenant_id: int, request: MembershipOnboardingUpdateRequest
    ) -> MembershipResponse:
        membership = self.repo.get_by_id_and_tenant(membership_id, tenant_id)
        if not membership:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Membership not found",
            )

        if membership.status == INACTIVE:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot update an inactive membership",
            )

        updates = request.model_dump(exclude_unset=True)
        if not updates:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No fields to update",
            )

        for field in updates:
            if updates[field] is None:
                continue
            if isinstance(updates[field], str):
                value = updates[field].strip()
                if not value:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"{field} cannot be empty",
                    )
                updates[field] = value
            setattr(membership, field, updates[field])

        membership.status = ACTIVE
        membership = self.repo.update(membership)
        return self._to_response(membership)
