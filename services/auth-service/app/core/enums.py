from enum import StrEnum


class AccountType(StrEnum):
    INDIVIDUAL = "individual"
    ORGANIZATION = "organization"


class UserStatus(StrEnum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    LOCKED = "locked"


class Role(StrEnum):
    INDIVIDUAL_USER = "individual_user"
    TENANT_ADMIN = "tenant_admin"
    TENANT_USER = "tenant_user"


class InvitationStatus(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class TokenType(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"


class OTPPurpose(StrEnum):
    REGISTRATION = "registration"
    PASSWORD_RESET = "password_reset"


class RegistrationStatus(StrEnum):
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"
