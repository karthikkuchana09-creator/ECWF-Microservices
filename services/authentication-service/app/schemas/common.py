from typing import Optional

from pydantic import BaseModel


class SuccessResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    error_code: str
    message: str
    details: Optional[dict] = None
