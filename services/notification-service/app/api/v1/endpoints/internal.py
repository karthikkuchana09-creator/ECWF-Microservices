from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.dependencies.database import get_db
from app.dependencies.internal_auth import verify_internal_api_key
from app.services.notification.notification_service import NotificationService
from app.schemas.notification.internal import (
    InternalSendEmailRequest,
    InternalSendOTPRequest,
    InternalNotificationResponse,
    InternalNotificationStatusResponse,
)

router = APIRouter(dependencies=[Depends(verify_internal_api_key)])


@router.post("/notifications/email", response_model=InternalNotificationResponse, status_code=status.HTTP_201_CREATED)
async def internal_send_email_notification(
    request: InternalSendEmailRequest,
    db: Session = Depends(get_db),
):
    service = NotificationService(db)
    notification = await service.send_email_notification(
        recipient=request.recipient,
        subject=request.subject,
        body=request.body,
        template_name=request.template_name,
        correlation_id=request.correlation_id,
    )
    return notification


@router.post("/notifications/otp", response_model=InternalNotificationResponse, status_code=status.HTTP_201_CREATED)
def internal_send_otp_notification(
    request: InternalSendOTPRequest,
    db: Session = Depends(get_db),
):
    service = NotificationService(db)
    notification = service.send_otp_notification(
        recipient=request.recipient,
        otp_code=request.otp_code,
        expiry_minutes=request.expiry_minutes,
        correlation_id=request.correlation_id,
    )
    return notification


@router.get("/notifications/{notification_id}", response_model=InternalNotificationStatusResponse)
def internal_get_notification_status(
    notification_id: str,
    db: Session = Depends(get_db),
):
    service = NotificationService(db)
    notification = service.check_notification_status(notification_id)
    if not notification:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found",
        )
    return notification
