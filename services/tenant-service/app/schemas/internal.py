from pydantic import BaseModel


class OnboardingRequest(BaseModel):
    organization_name: str
    organization_type: str = "business"
    primary_domain: str
    industry: str | None = None
    timezone: str | None = None
    currency: str | None = None
    created_by_user_id: int | None = None


class OnboardingResponse(BaseModel):
    organization_id: int
    tenant_id: int
    tenant_code: str
    status: str


class DomainCheckResponse(BaseModel):
    available: bool
    domain: str
