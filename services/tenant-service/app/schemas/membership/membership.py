from datetime import date, datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class MembershipCreateRequest(BaseModel):
    tenant_id: int
    organization_id: int
    user_id: int
    role_code: str = "tenant_user"
    status: str = "pending_onboarding"


class MembershipOnboardingUpdateRequest(BaseModel):
    employee_id: Optional[str] = None
    department: Optional[str] = None
    designation: Optional[str] = None
    manager: Optional[str] = None
    joining_date: Optional[date] = None
    location: Optional[str] = None


class MembershipResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int
    organization_id: int
    user_id: int
    role_code: str
    status: str
    employee_id: Optional[str] = None
    department: Optional[str] = None
    designation: Optional[str] = None
    manager: Optional[str] = None
    joining_date: Optional[date] = None
    location: Optional[str] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


class MembershipListResponse(BaseModel):
    memberships: list[MembershipResponse]
    total: int
