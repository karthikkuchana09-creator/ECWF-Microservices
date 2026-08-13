import logging
from typing import Optional
from app.core.config import settings
from app.providers.email.smtp_provider import smtp_provider

logger = logging.getLogger(__name__)


class EmailService:
    def __init__(self):
        self.delivery_mode = settings.EMAIL_DELIVERY_MODE

    def send_email(
        self,
        to_email: str,
        subject: str,
        body: str,
        is_html: bool = False,
    ) -> bool:
        if self.delivery_mode == "console":
            logger.info(f"[CONSOLE EMAIL] To: {to_email} | Subject: {subject}")
            logger.info(f"[CONSOLE EMAIL] Body: {body}")
            return True

        if self.delivery_mode == "smtp":
            return smtp_provider.send_email(
                to_email=to_email,
                subject=subject,
                body=body,
                is_html=is_html,
            )

        logger.warning(f"Unknown email delivery mode: {self.delivery_mode}")
        return False

    def send_otp_email(
        self,
        to_email: str,
        otp_code: str,
        expiry_minutes: int = 5,
    ) -> bool:
        subject = "Your ECWF Verification Code"
        body = (
            f"<h2>Verification Code</h2>"
            f"<p>Your verification code is:</p>"
            f"<h1 style='letter-spacing:5px;font-size:32px;'>{otp_code}</h1>"
            f"<p>This code will expire in {expiry_minutes} minutes.</p>"
            f"<p>If you did not request this code, please ignore this email.</p>"
        )
        return self.send_email(to_email=to_email, subject=subject, body=body, is_html=True)


email_service = EmailService()
