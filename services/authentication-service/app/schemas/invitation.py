from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr


class OrganizationUserInviteRequest(BaseModel):
    full_name: str
    personal_email: EmailStr
    role: str = "tenant_user"


class OrganizationUserInviteResponse(BaseModel):
    invitation_id: int
    full_name: str
    personal_email: EmailStr
    tenant_id: int
    organization_id: int
    role_code: str
    status: str
    expires_at: datetime


class AcceptInvitationRequest(BaseModel):
    full_name: Optional[str] = None
    password: Optional[str] = None
    confirm_password: Optional[str] = None


class AcceptInvitationResponse(BaseModel):
    message: str
    user_id: int
    email: EmailStr
    personal_email: EmailStr
    tenant_id: int
    organization_id: int
    role_code: str
    status: str
    must_change_password: bool = True


class RejectInvitationResponse(BaseModel):
    message: str
    invitation_id: int
    personal_email: EmailStr
    status: str


class CancelInvitationResponse(BaseModel):
    message: str
    invitation_id: int
    personal_email: EmailStr
    status: str


class InvitationListItem(BaseModel):
    id: int
    full_name: str
    personal_email: EmailStr
    role_code: str
    status: str
    expires_at: datetime
    accepted_at: Optional[datetime] = None
    rejected_at: Optional[datetime] = None
    created_at: datetime


class InvitationListResponse(BaseModel):
    invitations: list[InvitationListItem]
    total: int
