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
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class MembershipStatus(StrEnum):
    PENDING_ONBOARDING = "pending_onboarding"
    ACTIVE = "active"
    INACTIVE = "inactive"


class TokenType(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"


class OTPPurpose(StrEnum):
    REGISTRATION = "registration"
    PASSWORD_RESET = "password_reset"
    MFA_LOGIN = "mfa_login"
    MFA_SETUP = "mfa_setup"
    MFA_VERIFICATION = "mfa_verification"


class RegistrationStatus(StrEnum):
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"
