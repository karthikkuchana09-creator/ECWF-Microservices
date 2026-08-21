from pydantic import BaseModel, EmailStr

from app.schemas.user import UserInfo


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    user: UserInfo
    must_change_password: bool = False
