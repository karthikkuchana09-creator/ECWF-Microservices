from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr


class OrganizationCreate(BaseModel):
    name: str
    organization_type: str = "business"
    primary_domain: str
    industry: str | None = None
    timezone: str = "UTC"
    currency: str = "USD"
    created_by_user_id: int | None = None


class OrganizationUpdate(BaseModel):
    name: str | None = None
    organization_type: str | None = None
    primary_domain: str | None = None
    industry: str | None = None
    timezone: str | None = None
    currency: str | None = None
    status: str | None = None


class OrganizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    organization_type: str
    primary_domain: str
    industry: str | None
    timezone: str
    currency: str
    status: str
    created_by_user_id: int | None
    created_at: datetime
    updated_at: datetime
