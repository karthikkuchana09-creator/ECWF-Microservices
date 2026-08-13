from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    PROJECT_NAME: str = "ECWF Notification Service"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    DATABASE_URL: str = "mysql+pymysql://notification_user:notification_password@notification-db:3306/ecwf_notification_db"
    DATABASE_ECHO: bool = False
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10
    JWT_SECRET_KEY: str = "your-super-secret-jwt-key-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    INTERNAL_API_KEY: str = "replace_with_secure_internal_api_key"
    AUTH_SERVICE_URL: str = "http://auth-service:8001"
    SERVICE_TIMEOUT: float = 10.0
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_NAME: str = "ECWF Platform"
    SMTP_FROM_EMAIL: str = "noreply@ecwf.com"
    SMS_PROVIDER: str = "twilio"
    SMS_ACCOUNT_SID: str = ""
    SMS_AUTH_TOKEN: str = ""
    SMS_FROM_NUMBER: str = ""
    QUEUE_ENABLED: bool = True
    EMAIL_DELIVERY_MODE: str = "console"
    LOG_LEVEL: str = "INFO"
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
