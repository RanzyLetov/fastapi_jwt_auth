from typing import Any, ClassVar

from fastapi_mail import ConnectionConfig
from pydantic import EmailStr, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    DATABASE_URL: str = Field(...)

    RATE_LIMIT_STORAGE_URI: str = "memory://"
    FORWARDED_ALLOW_IPS: str = "127.0.0.1"

    ALGORITHM: str = "HS256"

    SECRET_KEY: str = Field(...)

    DEFAULT_HASHED_PASSWORD: str = (
        "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyYILp92S.0i"
    )

    CORS_ORIGINS: Any = ["http://localhost:3000"]

    COOKIE_SECURE: bool = Field(...)

    FRONTEND_URL: str = "http://localhost:3000"

    SMTP_HOST: str = Field(...)
    SMTP_PORT: int = Field(...)
    SMTP_USER: EmailStr = Field(...)
    SMTP_PASSWORD: SecretStr = Field(...)

    ROLE_HIERARCHY: ClassVar[dict[str, int]] = {
        "user": 1,
        "moderator": 2,
        "admin": 3,
    }

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def split_cors_origins(cls, value: str | list[str]) -> list[str]:
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")


settings = Settings()


email_config = ConnectionConfig(
    MAIL_SERVER=settings.SMTP_HOST,
    MAIL_PORT=int(settings.SMTP_PORT),
    MAIL_USERNAME=settings.SMTP_USER,
    MAIL_PASSWORD=settings.SMTP_PASSWORD,
    MAIL_FROM=settings.SMTP_USER,
    MAIL_STARTTLS=True,
    MAIL_SSL_TLS=False,
    USE_CREDENTIALS=True,
    VALIDATE_CERTS=True,
    TIMEOUT=15,
    MAIL_DEBUG=False,
    SUPPRESS_SEND=False,
    MAIL_FROM_NAME=None,
    TEMPLATE_FOLDER=None,
    LOCAL_HOSTNAME=None,
    CERT_BUNDLE=None,
)
