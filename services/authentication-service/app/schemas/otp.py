from typing import Optional

from pydantic import BaseModel


class VerifyOTPRequest(BaseModel):
    otp_code: str
    registration_token: Optional[str] = None
    otp_token: Optional[str] = None


class ResendOTPRequest(BaseModel):
    registration_token: Optional[str] = None
    otp_token: Optional[str] = None
