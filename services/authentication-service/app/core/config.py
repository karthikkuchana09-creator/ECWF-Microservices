from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    PROJECT_NAME: str = "ECWF Auth Service"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    APP_ENV: str = "development"

    DATABASE_URL: str = "mysql+pymysql://auth_user:auth_password@mysql:3306/ecwf_auth_db"
    DATABASE_ECHO: bool = False
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10

    JWT_SECRET_KEY: str = "your-super-secret-jwt-key-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    COOKIE_SECRET_KEY: str = ""
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: str = "lax"
    COOKIE_DOMAIN: str = ""
    COOKIE_PATH: str = "/"
    COOKIE_NAME_ACCESS_TOKEN: str = "access_token"
    COOKIE_NAME_REFRESH_TOKEN: str = "refresh_token"
    COOKIE_NAME_OTP: str = "otp_token"

    INTERNAL_API_KEY: str = "replace_with_secure_internal_api_key"

    TENANT_SERVICE_URL: str = "http://tenant-service:8003"
    NOTIFICATION_SERVICE_URL: str = "http://notification-service:8004"
    SERVICE_TIMEOUT: float = 10.0

    OTP_LENGTH: int = 6
    OTP_EXPIRE_MINUTES: int = 5
    OTP_MAX_ATTEMPTS: int = 5

    FRONTEND_URL: str = "http://localhost:3000"
    INVITATION_EXPIRE_DAYS: int = 7

    GOOGLE_OAUTH_CLIENT_ID: str = ""
    GOOGLE_OAUTH_CLIENT_SECRET: str = ""
    GOOGLE_OAUTH_REDIRECT_URI: str = ""
    GOOGLE_OAUTH_SCOPES: str = "openid email profile"
    GOOGLE_OAUTH_STATE_COOKIE_NAME: str = "google_oauth_state"
    GOOGLE_OAUTH_STATE_MAX_AGE_SECONDS: int = 600
    GOOGLE_OAUTH_AUTO_CREATE_USER: bool = True

    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_NAME: str = "ECWF Platform"
    SMTP_FROM_EMAIL: str = "noreply@ecwf.com"

    EMAIL_DELIVERY_MODE: str = "console"

    @property
    def development_otp_enabled(self) -> bool:
        """True only when running outside production with console email delivery.

        The development OTP must never be exposed by a production configuration,
        even if EMAIL_DELIVERY_MODE is misconfigured to ``console``.
        """
        return self.APP_ENV != "production" and self.EMAIL_DELIVERY_MODE == "console"

    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://localhost:8080"]

    RATE_LIMIT_REQUESTS: int = 100
    RATE_LIMIT_WINDOW: int = 60

    COOKIE_NAME_MFA_TOKEN: str = "mfa_token"

    MFA_ENABLED: bool = True
    MFA_OTP_LENGTH: int = 6
    MFA_OTP_EXPIRE_MINUTES: int = 5
    MFA_OTP_MAX_ATTEMPTS: int = 5
    MFA_OTP_RESEND_COOLDOWN_SECONDS: int = 60
    MFA_OTP_MAX_RESENDS: int = 3

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
