from pydantic import BaseModel, Field

from app.schemas.user import UserInfo


class MFAStatusResponse(BaseModel):
    mfa_enabled: bool


class MFAEnableResponse(BaseModel):
    message: str
    mfa_setup_token: str
    challenge_id: str


class MFAVerifySetupRequest(BaseModel):
    otp_code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    mfa_setup_token: str | None = None


class MFAVerifySetupResponse(BaseModel):
    message: str
    mfa_enabled: bool


class MFADisableResponse(BaseModel):
    message: str
    mfa_disable_token: str
    challenge_id: str


class MFAVerifyDisableRequest(BaseModel):
    otp_code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    mfa_disable_token: str | None = None


class MFAVerifyDisableResponse(BaseModel):
    message: str
    mfa_enabled: bool


# ─── MFA Login Flow ─────────────────────────────────────────────────────────


class MFALoginRequiredResponse(BaseModel):
    mfa_required: bool = True
    challenge_id: str
    message: str = "MFA verification required"
    user: UserInfo


class MFAVerifyLoginRequest(BaseModel):
    otp_code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
    mfa_token: str | None = None


class MFAResendRequest(BaseModel):
    mfa_token: str | None = None


class MFAResendResponse(BaseModel):
    message: str
    challenge_id: str
