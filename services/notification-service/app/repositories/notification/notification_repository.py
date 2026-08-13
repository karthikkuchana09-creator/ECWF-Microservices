from sqlalchemy.orm import Session
from sqlalchemy import select, update, func
from typing import Optional
from app.models.notification.notification_log import NotificationLog


class NotificationRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, notification: NotificationLog) -> NotificationLog:
        self.db.add(notification)
        self.db.commit()
        self.db.refresh(notification)
        return notification

    def get_by_id(self, notification_id: str) -> Optional[NotificationLog]:
        stmt = select(NotificationLog).where(NotificationLog.id == notification_id)
        result = self.db.execute(stmt)
        return result.scalar_one_or_none()

    def update_status(
        self,
        notification_id: str,
        status: str,
        error_message: Optional[str] = None,
    ) -> Optional[NotificationLog]:
        notification = self.get_by_id(notification_id)
        if not notification:
            return None
        notification.status = status
        if error_message is not None:
            notification.error_message = error_message
        if status == "sent":
            from datetime import datetime
            notification.sent_at = datetime.utcnow()
        self.db.commit()
        self.db.refresh(notification)
        return notification

    def increment_retry_count(self, notification_id: str) -> Optional[NotificationLog]:
        notification = self.get_by_id(notification_id)
        if not notification:
            return None
        notification.retry_count += 1
        self.db.commit()
        self.db.refresh(notification)
        return notification

    def list_notifications(
        self,
        recipient: Optional[str] = None,
        notification_type: Optional[str] = None,
        status: Optional[str] = None,
        skip: int = 0,
        limit: int = 20,
    ) -> list[NotificationLog]:
        stmt = select(NotificationLog)
        if recipient:
            stmt = stmt.where(NotificationLog.recipient == recipient)
        if notification_type:
            stmt = stmt.where(NotificationLog.notification_type == notification_type)
        if status:
            stmt = stmt.where(NotificationLog.status == status)
        stmt = stmt.order_by(NotificationLog.created_at.desc()).offset(skip).limit(limit)
        result = self.db.execute(stmt)
        return list(result.scalars().all())

    def count_notifications(
        self,
        recipient: Optional[str] = None,
        notification_type: Optional[str] = None,
        status: Optional[str] = None,
    ) -> int:
        stmt = select(func.count(NotificationLog.id))
        if recipient:
            stmt = stmt.where(NotificationLog.recipient == recipient)
        if notification_type:
            stmt = stmt.where(NotificationLog.notification_type == notification_type)
        if status:
            stmt = stmt.where(NotificationLog.status == status)
        result = self.db.execute(stmt)
        return result.scalar_one()
