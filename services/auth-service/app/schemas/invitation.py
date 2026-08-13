from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr


class OrganizationUserInviteRequest(BaseModel):
    email: EmailStr
    role: str = "tenant_user"


class OrganizationUserInviteResponse(BaseModel):
    invitation_id: int
    email: EmailStr
    tenant_id: int
    organization_id: int
    role: str
    status: str
    invitation_token: str
    expires_at: datetime


class AcceptInvitationRequest(BaseModel):
    full_name: Optional[str] = None
    password: Optional[str] = None
    confirm_password: Optional[str] = None


class AcceptInvitationResponse(BaseModel):
    message: str
    user_id: int
    email: EmailStr
    tenant_id: int
    organization_id: int
    role: str
    status: str


class CancelInvitationResponse(BaseModel):
    message: str
    invitation_id: int
    email: EmailStr
    status: str
