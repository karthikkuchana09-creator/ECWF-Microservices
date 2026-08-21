from datetime import datetime
from typing import Optional

from pydantic import BaseModel, EmailStr


class UserInfo(BaseModel):
    id: int
    email: EmailStr
    account_type: str
    role: str
    must_change_password: bool = False
    mfa_enabled: bool = False


class UserProfileResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    account_type: str
    role: str
    status: str
    is_email_verified: bool
    created_at: datetime
    updated_at: Optional[datetime] = None


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str
    confirm_password: str
