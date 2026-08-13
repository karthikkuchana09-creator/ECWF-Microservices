from pydantic import BaseModel
from typing import Optional


class ServiceErrorResponse(BaseModel):
    error_code: str
    message: str
    correlation_id: Optional[str] = None
    details: Optional[dict] = None


class ValidationErrorDetail(BaseModel):
    field: str
    message: str
    error_code: str
