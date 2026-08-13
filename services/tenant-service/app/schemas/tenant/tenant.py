from datetime import datetime
from pydantic import BaseModel, ConfigDict


class TenantCreate(BaseModel):
    organization_id: int
    tenant_code: str | None = None


class TenantUpdate(BaseModel):
    status: str | None = None


class TenantResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    tenant_code: str
    status: str
    created_at: datetime
    updated_at: datetime
