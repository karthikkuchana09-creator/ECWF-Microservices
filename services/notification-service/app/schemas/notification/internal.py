from pydantic import BaseModel, EmailStr, Field
from datetime import datetime
from typing import Optional


class InternalSendEmailRequest(BaseModel):
    recipient: EmailStr
    subject: str = Field(..., min_length=1, max_length=255)
    body: str = Field(..., min_length=1)
    template_name: Optional[str] = None
    template_variables: Optional[dict] = None
    correlation_id: Optional[str] = None


class InternalSendOTPRequest(BaseModel):
    recipient: EmailStr
    otp_code: str = Field(..., min_length=4, max_length=8)
    expiry_minutes: int = Field(default=5, ge=1, le=30)
    correlation_id: Optional[str] = None


class InternalNotificationResponse(BaseModel):
    id: str
    recipient: str
    notification_type: str
    channel: str
    status: str
    subject: Optional[str] = None
    template_name: Optional[str] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class InternalNotificationStatusResponse(BaseModel):
    id: str
    status: str
    recipient: str
    notification_type: str
    channel: str
    error_message: Optional[str] = None
    retry_count: int
    created_at: datetime
    sent_at: Optional[datetime] = None
    updated_at: datetime

    model_config = {"from_attributes": True}
