from typing import Annotated

from fastapi import Depends
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.exceptions import (
    EmailNotVerifiedError,
    InvalidTokenError,
    PermissionDeniedError,
)
from app.core.security import decode_token
from app.models.user import User
from app.schemas.token import AccessTokenData
from app.services.auth_service import AuthService
from app.services.email_service import EmailService
from app.services.health_service import HealthService

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/auth/login")


def get_health_service(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> HealthService:
    return HealthService(db)


def require_access_token(
    token: Annotated[str, Depends(oauth2_scheme)],
) -> AccessTokenData:
    return decode_token(token, AccessTokenData)


def get_email_service() -> EmailService:
    return EmailService()


async def require_verified_user(
    token_data: Annotated[AccessTokenData, Depends(require_access_token)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AccessTokenData:
    user_stmt = select(User).where(User.id == token_data.sub)
    user = (await db.execute(user_stmt)).scalar_one_or_none()
    if user is None:
        raise InvalidTokenError

    if not user.is_verified:
        raise EmailNotVerifiedError

    return token_data


def get_auth_service(
    db: Annotated[AsyncSession, Depends(get_db)],
) -> AuthService:
    return AuthService(db)


def require_role(min_role: str):
    async def role_checker(
        db: Annotated[AsyncSession, Depends(get_db)],
        user_token: Annotated[AccessTokenData, Depends(require_access_token)],
    ) -> AccessTokenData:
        user_stmt = select(User).where(User.id == user_token.sub)
        user = (await db.execute(user_stmt)).scalar_one_or_none()
        if user is None:
            raise InvalidTokenError

        if user.role is None:
            raise PermissionDeniedError

        user_level = settings.ROLE_HIERARCHY.get(user.role, 0)
        required_level = settings.ROLE_HIERARCHY.get(min_role, 0)

        if user_level < required_level:
            raise PermissionDeniedError
        return user_token

    return role_checker
