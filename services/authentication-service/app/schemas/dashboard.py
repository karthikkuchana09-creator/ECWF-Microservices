from typing import Optional

from pydantic import BaseModel

from app.schemas.organization import OrganizationProfileResponse
from app.schemas.user import UserProfileResponse


class DashboardMemberships(BaseModel):
    count: int = 0
    organization_id: Optional[int] = None
    tenant_id: Optional[int] = None


class IndividualDashboardResponse(BaseModel):
    profile: UserProfileResponse
    memberships: DashboardMemberships


class OrganizationDashboardTenant(BaseModel):
    id: int
    tenant_code: str
    status: str


class OrganizationDashboardOverview(BaseModel):
    members: int


class OrganizationDashboardResponse(BaseModel):
    organization: OrganizationProfileResponse
    tenant: OrganizationDashboardTenant
    overview: OrganizationDashboardOverview
