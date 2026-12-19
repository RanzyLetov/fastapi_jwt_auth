import asyncio
import hashlib
from datetime import datetime, timedelta, timezone
from typing import TypeVar
from uuid import UUID, uuid4

import bcrypt
import jwt
from pydantic import ValidationError

from app.core.config import settings
from app.core.exceptions import InvalidTokenError
from app.core.logger import logger
from app.schemas.token import AccessTokenData, RefreshTokenData, TokenData

T = TypeVar("T", bound=TokenData)


async def hash_password_async(password: str) -> str:
    return await asyncio.to_thread(hash_password, password)


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


async def verify_password_async(password: str, hashed_password: str) -> bool:
    return await asyncio.to_thread(verify_password, password, hashed_password)


def verify_password(password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(
        password.encode("utf-8"),
        hashed_password.encode("utf-8"),
    )


def create_access_token(user_id: UUID) -> str:
    now = datetime.now(timezone.utc)

    payload = AccessTokenData(
        sub=user_id,
        exp=int((now + timedelta(minutes=15)).timestamp()),
        iat=int(now.timestamp()),
        type="access",
        jti=str(uuid4()),
    ).model_dump(mode="json")

    return jwt.encode(payload, key=settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_refresh_token(user_id: UUID) -> str:
    now = datetime.now(timezone.utc)

    payload = RefreshTokenData(
        sub=user_id,
        exp=int((now + timedelta(days=30)).timestamp()),
        iat=int(now.timestamp()),
        type="refresh",
        jti=str(uuid4()),
    ).model_dump(mode="json")

    return jwt.encode(payload, key=settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str, model: type[T]) -> T:
    try:
        decoded_dict = jwt.decode(
            token, key=settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
        )
        return model(**decoded_dict)
    except (jwt.PyJWTError, ValidationError) as err:
        logger.warning("Invalid token: %s", err)
        raise InvalidTokenError from err


def hash_token(string: str) -> str:
    return hashlib.sha256(string.encode("utf-8")).hexdigest()
