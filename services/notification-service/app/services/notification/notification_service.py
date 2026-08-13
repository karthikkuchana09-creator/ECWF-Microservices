import uuid
import logging
from datetime import datetime
from typing import Optional

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.internal_http import call_downstream, http_timeout
from app.models.notification.notification_log import NotificationLog
from app.repositories.notification.notification_repository import NotificationRepository
from app.services.email.email_service import email_service

logger = logging.getLogger(__name__)


class NotificationService:
    def __init__(self, db: Session):
        self.db = db
        self.repo = NotificationRepository(db)

    async def _resolve_recipient_name(self, recipient: str) -> Optional[str]:
        """Resolve a recipient's full name from the Auth Service via HTTPX."""

        auth_url = f"{settings.AUTH_SERVICE_URL}/api/v1/internal/v1/users/by-email/{recipient}"

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client, "GET", auth_url, "Auth Service"
            )
            if response.status_code != status.HTTP_200_OK:
                return None
            return response.json().get("full_name")

    async def send_email_notification(
        self,
        recipient: str,
        subject: str,
        body: str,
        template_name: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> NotificationLog:
        notification = NotificationLog(
            id=str(uuid.uuid4()),
            recipient=recipient,
            notification_type="email",
            channel="email",
            subject=subject,
            template_name=template_name,
            status="pending",
            correlation_id=correlation_id,
        )
        notification = self.repo.create(notification)

        try:
            recipient_name = await self._resolve_recipient_name(recipient)
            if recipient_name:
                body = f"Hello {recipient_name},\n\n{body}"

            success = email_service.send_email(
                to_email=recipient,
                subject=subject,
                body=body,
            )
            if success:
                notification = self.repo.update_status(notification.id, "sent")
            else:
                notification = self.repo.update_status(
                    notification.id, "failed", error_message="Email delivery failed"
                )
        except Exception as e:
            logger.error(f"Failed to send email notification: {e}")
            notification = self.repo.update_status(
                notification.id, "failed", error_message=str(e)
            )

        return notification

    def send_otp_notification(
        self,
        recipient: str,
        otp_code: str,
        expiry_minutes: int = 5,
        correlation_id: Optional[str] = None,
    ) -> NotificationLog:
        notification = NotificationLog(
            id=str(uuid.uuid4()),
            recipient=recipient,
            notification_type="otp",
            channel="email",
            subject="Your Verification Code",
            template_name="otp",
            status="pending",
            correlation_id=correlation_id,
        )
        notification = self.repo.create(notification)

        try:
            success = email_service.send_otp_email(
                to_email=recipient,
                otp_code=otp_code,
                expiry_minutes=expiry_minutes,
            )
            if success:
                notification = self.repo.update_status(notification.id, "sent")
            else:
                notification = self.repo.update_status(
                    notification.id, "failed", error_message="OTP email delivery failed"
                )
        except Exception as e:
            logger.error(f"Failed to send OTP notification: {e}")
            notification = self.repo.update_status(
                notification.id, "failed", error_message=str(e)
            )

        return notification

    def check_notification_status(self, notification_id: str) -> Optional[NotificationLog]:
        return self.repo.get_by_id(notification_id)


notification_service_factory = NotificationService
