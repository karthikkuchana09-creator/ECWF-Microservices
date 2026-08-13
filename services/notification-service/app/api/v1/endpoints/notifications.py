from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.dependencies.database import get_db
from app.dependencies.auth import get_current_user
from app.services.notification.notification_service import NotificationService
from app.schemas.notification.notification import (
    SendEmailRequest,
    SendOTPRequest,
    NotificationResponse,
    NotificationStatusResponse,
)

router = APIRouter()


@router.post("/email", response_model=NotificationResponse, status_code=status.HTTP_201_CREATED)
async def send_email_notification(
    request: SendEmailRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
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


@router.post("/otp", response_model=NotificationResponse, status_code=status.HTTP_201_CREATED)
def send_otp_notification(
    request: SendOTPRequest,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    service = NotificationService(db)
    notification = service.send_otp_notification(
        recipient=request.recipient,
        otp_code=request.otp_code,
        expiry_minutes=request.expiry_minutes,
        correlation_id=request.correlation_id,
    )
    return notification


@router.get("/{notification_id}", response_model=NotificationStatusResponse)
def get_notification_status(
    notification_id: str,
    db: Session = Depends(get_db),
    current_user: dict = Depends(get_current_user),
):
    service = NotificationService(db)
    notification = service.check_notification_status(notification_id)
    if not notification:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Notification not found",
        )
    return notification
