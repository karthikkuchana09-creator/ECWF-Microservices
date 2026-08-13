from pydantic import BaseModel
from typing import Optional


class OnboardingRequest(BaseModel):
    organization_name: str
    organization_type: str
    primary_domain: str
    industry: Optional[str] = None
    timezone: Optional[str] = None
    currency: Optional[str] = None
    created_by_user_id: Optional[int] = None


class OnboardingResponse(BaseModel):
    organization_id: int
    tenant_id: int
    tenant_code: str
    status: str


class DomainCheckResponse(BaseModel):
    available: bool
    domain: str


class OrganizationResponse(BaseModel):
    id: int
    name: str
    organization_type: str
    primary_domain: str
    industry: Optional[str] = None
    timezone: Optional[str] = None
    currency: Optional[str] = None
    status: str
    created_by_user_id: Optional[int] = None


class TenantResponse(BaseModel):
    id: int
    organization_id: int
    tenant_code: str
    status: str
