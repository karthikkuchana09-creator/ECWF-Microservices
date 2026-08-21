from typing import Optional

from pydantic import BaseModel, EmailStr


class IndividualRegistrationRequest(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    confirm_password: str


class OrganizationRegistrationRequest(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    confirm_password: str
    organization_name: str
    organization_type: str
    industry: Optional[str] = None
    timezone: Optional[str] = None
    currency: Optional[str] = None


class RegisterRequest(BaseModel):
    full_name: str
    email: EmailStr
    password: str
    confirm_password: str
    account_type: str
    organization_name: Optional[str] = None
    organization_type: Optional[str] = None
    industry: Optional[str] = None
    timezone: Optional[str] = None
    currency: Optional[str] = None


class RegistrationResponse(BaseModel):
    message: str
    registration_token: str
    development_otp: Optional[str] = None
