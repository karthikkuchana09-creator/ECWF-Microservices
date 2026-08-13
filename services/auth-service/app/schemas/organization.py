from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class OrganizationProfileUpdate(BaseModel):
    name: Optional[str] = None
    organization_type: Optional[str] = None
    industry: Optional[str] = None
    timezone: Optional[str] = None
    currency: Optional[str] = None


class OrganizationProfileResponse(BaseModel):
    id: int
    tenant_id: int
    name: str
    organization_type: str
    primary_domain: str
    industry: Optional[str] = None
    timezone: str
    currency: str
    status: str
    created_at: datetime
    updated_at: datetime
