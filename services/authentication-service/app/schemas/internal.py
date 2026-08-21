from typing import Optional

from pydantic import BaseModel, EmailStr


class InternalCreateUserRequest(BaseModel):
    email: EmailStr
    full_name: str
    password: str
    account_type: str
    role: str
    organization_id: Optional[int] = None
    tenant_id: Optional[int] = None


class InternalCreateUserResponse(BaseModel):
    user_id: int
    email: EmailStr
    status: str


class InternalUserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    status: str
