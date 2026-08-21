from datetime import datetime, timedelta, timezone

import httpx
from fastapi import HTTPException, status
from sqlalchemy.orm import Session
from app.core.security import hash_password
from app.core.config import settings
from app.core.internal_http import bad_gateway, call_downstream, http_timeout
from app.core.otp_security import create_otp_token
from app.core.validators import validate_personal_email, validate_business_email
from app.repositories.user_repository import user_repository
from app.repositories.otp_verification_repository import otp_verification_repository
from app.services.otp_service import otp_service, RetryableOTPError
from app.schemas.registration import (
    IndividualRegistrationRequest,
    OrganizationRegistrationRequest,
    RegisterRequest,
    RegistrationResponse,
)


class RegistrationService:
    async def _send_otp_email(self, email: str, otp_code: str, purpose: str, correlation_id: str = None):
        notification_url = f"{settings.NOTIFICATION_SERVICE_URL}/internal/v1/notifications/otp"
        notification_data = {
            "recipient": email,
            "otp_code": otp_code,
            "expiry_minutes": settings.OTP_EXPIRE_MINUTES,
            "correlation_id": correlation_id,
        }

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            response = await call_downstream(
                client, "POST", notification_url, "Notification Service", notification_data
            )
            if response.status_code != status.HTTP_201_CREATED:
                raise bad_gateway("Notification Service", status.HTTP_201_CREATED, response)

    def _validate_credentials(self, db: Session, email: str, password: str, confirm_password: str, account_type: str):
        existing = user_repository.get_by_email(db, email)
        if existing:
            raise ValueError("Email already registered")

        pending = otp_verification_repository.get_pending_by_email(db, email, "registration")
        if pending:
            raise ValueError("Email already registered")

        if password != confirm_password:
            raise ValueError("Passwords do not match")

        from app.core.security import validate_password_policy
        valid, policy_errors = validate_password_policy(password)
        if not valid:
            raise ValueError("; ".join(policy_errors))

        if account_type == "individual":
            if not validate_personal_email(email):
                raise ValueError("Email must be a personal email address (e.g., gmail.com, yahoo.com)")
        elif account_type == "organization":
            if not validate_business_email(email):
                raise ValueError("Email must be an official business email address")

    async def _check_organization_domain_available(self, email: str) -> str:
        """Return the business domain if it is not already registered, else raise 409.

        The conflict message is intentionally generic so that it does not disclose
        any details about the existing organization or its owner.
        """
        domain = email.split("@")[-1]
        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            domain_response = await call_downstream(
                client,
                "GET",
                f"{settings.TENANT_SERVICE_URL}/internal/v1/organizations/domain/{domain}",
                "Tenant Service",
            )
            if domain_response.status_code != status.HTTP_200_OK:
                raise bad_gateway("Tenant Service", status.HTTP_200_OK, domain_response)
            if not domain_response.json().get("available"):
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="An organization is already registered with this business domain",
                )
        return domain

    def _build_payload(self, email: str, data, account_type: str) -> dict:
        otp_payload, otp_code = otp_service.create_otp_payload(email, "registration")
        payload = {
            "flow_token": create_otp_token(),
            "stage": "pending_otp",
            "email": email,
            "full_name": data.full_name,
            "password_hash": hash_password(data.password),
            "account_type": account_type,
            **otp_payload,
        }
        if account_type == "organization":
            payload.update(
                {
                    "organization_name": data.organization_name,
                    "organization_type": data.organization_type,
                    "industry": data.industry,
                    "timezone": data.timezone,
                    "currency": data.currency,
                }
            )
        return payload, otp_code

    def _persist_otp(
        self, db: Session, email: str, purpose: str, flow_token: str, otp_payload: dict
    ) -> None:
        expires_at = datetime.fromisoformat(otp_payload["expires_at"]).replace(tzinfo=None)
        otp_verification_repository.create(
            db,
            email=email,
            purpose=purpose,
            flow_token=flow_token,
            otp_hash=otp_payload["otp_hash"],
            expires_at=expires_at,
        )

    def _registration_response(self, message: str, flow_token: str, otp_code: str) -> RegistrationResponse:
        dev_otp = otp_code if settings.development_otp_enabled else None
        return RegistrationResponse(
            message=message,
            registration_token=flow_token,
            development_otp=dev_otp,
        )

    async def start_registration(self, db: Session, data: RegisterRequest) -> tuple[RegistrationResponse, str]:
        account_type = (data.account_type or "").strip().lower()
        if account_type not in ("individual", "organization"):
            raise ValueError("Account type is mandatory and must be 'individual' or 'organization'")

        if account_type == "organization" and not data.organization_name:
            raise ValueError("Organization name is required for organization accounts")

        self._validate_credentials(db, data.email, data.password, data.confirm_password, account_type)

        if account_type == "organization":
            await self._check_organization_domain_available(data.email)

        payload, otp_code = self._build_payload(data.email, data, account_type)
        self._persist_otp(db, data.email, "registration", payload["flow_token"], payload)
        await self._send_otp_email(data.email, otp_code, "registration")

        otp_token = otp_service.create_otp_token(payload)
        return self._registration_response("OTP sent to your email", payload["flow_token"], otp_code), otp_token

    async def start_individual_registration(
        self, db: Session, data: IndividualRegistrationRequest
    ) -> tuple[RegistrationResponse, str]:
        req = RegisterRequest(
            full_name=data.full_name,
            email=data.email,
            password=data.password,
            confirm_password=data.confirm_password,
            account_type="individual",
        )
        return await self.start_registration(db, req)

    async def start_organization_registration(
        self, db: Session, data: OrganizationRegistrationRequest
    ) -> tuple[RegistrationResponse, str]:
        req = RegisterRequest(
            full_name=data.full_name,
            email=data.email,
            password=data.password,
            confirm_password=data.confirm_password,
            account_type="organization",
            organization_name=data.organization_name,
            organization_type=data.organization_type,
            industry=data.industry,
            timezone=data.timezone,
            currency=data.currency,
        )
        return await self.start_registration(db, req)

    async def verify_registration_otp(
        self, db: Session, registration_token: str, otp_code: str, flow_payload: dict
    ) -> tuple[dict, None]:
        if not flow_payload:
            raise ValueError("Registration session expired or invalid")

        if flow_payload.get("flow_token") != registration_token:
            raise ValueError("Invalid registration token")

        if flow_payload.get("stage") != "pending_otp":
            raise ValueError("Registration already processed")

        verified, updated_payload, reason = otp_service.verify(flow_payload, "registration", otp_code)

        otp_record = otp_verification_repository.get_latest_by_flow_token(
            db, flow_payload["flow_token"], "registration"
        )
        if not verified:
            if otp_record and otp_record.status == "pending":
                otp_verification_repository.update_attempts(db, otp_record)
            if reason == "invalid" and updated_payload:
                raise RetryableOTPError("Invalid OTP code", updated_payload)
            raise ValueError("Invalid or expired OTP")

        email = flow_payload["email"]
        account_type = flow_payload["account_type"]
        is_organization = account_type == "organization" and flow_payload.get("organization_name")

        org_id = None
        tenant_id = None
        tenant_code = None

        async with httpx.AsyncClient(timeout=http_timeout()) as client:
            if is_organization:
                domain = email.split("@")[-1]
                domain_response = await call_downstream(
                    client,
                    "GET",
                    f"{settings.TENANT_SERVICE_URL}/internal/v1/organizations/domain/{domain}",
                    "Tenant Service",
                )
                if domain_response.status_code != status.HTTP_200_OK:
                    raise bad_gateway("Tenant Service", status.HTTP_200_OK, domain_response)
                if not domain_response.json().get("available"):
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="An organization is already registered with this business domain",
                    )

            user = user_repository.create(
                db,
                email=email,
                full_name=flow_payload["full_name"],
                password_hash=flow_payload["password_hash"],
                account_type=account_type,
                role="individual_user" if account_type == "individual" else "tenant_admin",
                status="active",
                is_email_verified=True,
            )

            if is_organization:
                onboarding_data = {
                    "organization_name": flow_payload["organization_name"],
                    "organization_type": flow_payload["organization_type"] or "business",
                    "primary_domain": domain,
                    "industry": flow_payload.get("industry"),
                    "timezone": flow_payload.get("timezone"),
                    "currency": flow_payload.get("currency"),
                    "created_by_user_id": user.id,
                }

                onboarding_response = await call_downstream(
                    client,
                    "POST",
                    f"{settings.TENANT_SERVICE_URL}/internal/v1/organizations/onboarding",
                    "Tenant Service",
                    onboarding_data,
                )
                if onboarding_response.status_code != status.HTTP_201_CREATED:
                    # Provisioning failed (e.g. the domain was claimed concurrently).
                    # Remove the user so no partial account exists without an org/tenant.
                    user_repository.delete(db, user.id)
                    if onboarding_response.status_code == status.HTTP_409_CONFLICT:
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail="An organization is already registered with this business domain",
                        )
                    raise bad_gateway("Tenant Service", status.HTTP_201_CREATED, onboarding_response)

                onboarding = onboarding_response.json()
                org_id = onboarding.get("organization_id")
                tenant_id = onboarding.get("tenant_id")
                tenant_code = onboarding.get("tenant_code")

                user_repository.update(db, user.id, organization_id=org_id, tenant_id=tenant_id)

                activate_response = await call_downstream(
                    client,
                    "POST",
                    f"{settings.TENANT_SERVICE_URL}/internal/v1/organizations/{org_id}/activate",
                    "Tenant Service",
                    {},
                )
                if activate_response.status_code != status.HTTP_200_OK:
                    raise bad_gateway("Tenant Service", status.HTTP_200_OK, activate_response)

            if otp_record and otp_record.status == "pending":
                otp_verification_repository.mark_verified(db, otp_record)

        return (
            {
                "message": "Registration completed successfully",
                "user_id": user.id,
                "email": user.email,
                "account_type": user.account_type,
                "organization_id": org_id,
                "tenant_id": tenant_id,
                "tenant_code": tenant_code,
            },
            None,
        )

    async def resend_registration_otp(
        self, db: Session, registration_token: str, flow_payload: dict
    ) -> tuple[RegistrationResponse, str]:
        if not flow_payload:
            raise ValueError("Registration session expired or invalid")

        if flow_payload.get("flow_token") != registration_token:
            raise ValueError("Invalid registration token")

        if flow_payload.get("stage") != "pending_otp":
            raise ValueError("Registration already processed")

        otp_payload, otp_code = otp_service.create_otp_payload(flow_payload["email"], "registration")
        updated_payload = {**flow_payload, **otp_payload}
        self._persist_otp(db, flow_payload["email"], "registration", flow_payload["flow_token"], otp_payload)

        await self._send_otp_email(flow_payload["email"], otp_code, "registration")

        otp_token = otp_service.create_otp_token(updated_payload)
        return self._registration_response("OTP resent to your email", flow_payload["flow_token"], otp_code), otp_token


registration_service = RegistrationService()
