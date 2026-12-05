from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.logger import logger
from app.core.security import decode_token
from app.models.user import User
from app.schemas.token import TokenData
from app.services.auth_services import AuthService
from app.services.email_service import EmailService

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/auth/login")


def require_access_token(token: Annotated[str, Depends(oauth2_scheme)]) -> TokenData:
    try:
        token_dict = decode_token(token)
        if token_dict.type != "access":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials"
            )
    except jwt.PyJWTError as err:
        logger.error("JWT decoding failed: %s", err)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials"
        ) from err

    return token_dict


def get_email_service() -> EmailService:
    return EmailService()


def require_verified_user(
    token_data: Annotated[TokenData, Depends(require_access_token)],
    db: Annotated[Session, Depends(get_db)],
) -> TokenData:
    user = db.query(User).filter(User.id == token_data.sub).first()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials"
        )
    if not user.is_verified:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Email not verified")
    return token_data


def get_auth_service(
    db: Annotated[Session, Depends(get_db)],
    email_service: Annotated[EmailService, Depends(get_email_service)],
) -> AuthService:
    return AuthService(db, email_service)


def require_role(min_role: str):
    def role_checker(
        db: Annotated[Session, Depends(get_db)],
        user_token: Annotated[TokenData, Depends(require_access_token)],
    ) -> TokenData:

        user: User = db.query(User).filter(User.id == user_token.sub).first()
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Could not validate credentials"
            )

        if user.role is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Not enough permissions"
            )

        user_level = settings.ROLE_HIERARCHY.get(user.role, 0)
        required_level = settings.ROLE_HIERARCHY.get(min_role, 0)

        if user_level < required_level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN, detail="Not enough permissions"
            )
        return user_token

    return role_checker
