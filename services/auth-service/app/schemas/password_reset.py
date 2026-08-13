from typing import Optional

from pydantic import BaseModel, EmailStr


class PasswordResetStartRequest(BaseModel):
    email: EmailStr


class VerifyPasswordResetOTPRequest(BaseModel):
    otp_code: str
    reset_token: Optional[str] = None
    otp_token: Optional[str] = None


class CompletePasswordResetRequest(BaseModel):
    verified_reset_token: Optional[str] = None
    new_password: str
    confirm_new_password: str


class PasswordResetResponse(BaseModel):
    message: str
    reset_token: Optional[str] = None
    development_otp: Optional[str] = None
