from pydantic import BaseModel, EmailStr
from typing import Optional


class CreateIdentityRequest(BaseModel):
    email: EmailStr
    full_name: str
    password: str
    account_type: str
    role: str
    organization_id: Optional[int] = None
    tenant_id: Optional[int] = None


class CreateIdentityResponse(BaseModel):
    user_id: int
    email: EmailStr
    status: str


class InternalUserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    status: str


class PasswordUpdateRequest(BaseModel):
    new_password: str


class RevokeSessionsResponse(BaseModel):
    message: str
    revoked_count: int
