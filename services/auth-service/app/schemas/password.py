from pydantic import BaseModel


class PasswordUpdateRequest(BaseModel):
    new_password: str
