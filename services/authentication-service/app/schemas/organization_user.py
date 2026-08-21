from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr

from app.core.enums import UserStatus


class OrganizationUserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    account_type: str
    role: str
    status: str
    is_email_verified: bool
    tenant_id: Optional[int] = None
    organization_id: Optional[int] = None
    created_at: datetime
    updated_at: Optional[datetime] = None


class OrganizationUserListResponse(BaseModel):
    users: list[OrganizationUserResponse]
    total: int


class OrganizationUserUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    role: Optional[str] = None


class OrganizationUserStatusUpdateRequest(BaseModel):
    status: UserStatus
