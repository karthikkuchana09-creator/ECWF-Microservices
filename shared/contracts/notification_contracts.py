from pydantic import BaseModel
from typing import Optional, Dict, Any


class SendEmailRequest(BaseModel):
    recipient: str
    subject: str
    template_name: str
    context: Dict[str, Any] = {}


class SendOTPRequest(BaseModel):
    recipient: str
    purpose: str
    otp_code: str
    expires_in_minutes: int = 5


class NotificationResponse(BaseModel):
    id: int
    status: str
    created_at: Optional[str] = None


class NotificationStatusResponse(BaseModel):
    id: int
    status: str
    recipient: str
    notification_type: Optional[str] = None
