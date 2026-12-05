import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import BackgroundTasks, HTTPException, status
from fastapi.concurrency import run_in_threadpool
from pydantic import EmailStr
from sqlalchemy import delete, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm.session import Session

from app.core.config import settings
from app.core.exceptions import UserNotFoundError
from app.core.logger import logger
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.models.user import PasswordReset, Refresh, User, Verification
from app.services.email_service import EmailService


class AuthService:
    def __init__(self, db: Session, email_service: EmailService):
        self.db = db
        self.email_service = email_service

    def create_user(self, username: str, first_name: str, email: str, password: str):

        existing_user = (
            self.db.query(User).filter(or_(User.email == email, User.username == username)).first()
        )

        if existing_user:
            logger.warning("Attempted to register with existing email/username: %s", email)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email or username already exists.",
            )

        db_user = User(
            username=username,
            first_name=first_name,
            email=email,
            role="user",
            hashed_password=hash_password(password),
        )

        self.db.add(db_user)

        try:
            self.db.flush()
        except IntegrityError:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email or username already exists.",
            ) from None

        logger.info("User registered successfully: %s", db_user.id)

    def authenticate_user(
        self,
        login: str,
        password: str,
    ):

        found_user = (
            self.db.query(User).filter(or_(User.username == login, User.email == login)).first()
        )

        if found_user is None:
            verify_password(password=password, hashed_password=settings.DEFAULT_HASHED_PASSWORD)
            logger.warning("Invalid email or password: %s", login)
            raise HTTPException(status_code=401, detail="Invalid email or password") from None

        if not verify_password(password=password, hashed_password=found_user.hashed_password):
            logger.warning("Invalid email or password: %s", login)
            raise HTTPException(status_code=401, detail="Invalid email or password") from None

        access_token = create_access_token(found_user.id)
        refresh_token = create_refresh_token(found_user.id)
        refresh_token_data = decode_token(refresh_token)

        db_refresh_token = Refresh(
            user_id=found_user.id,
            jti=refresh_token_data.jti,
            expires_at=datetime.fromtimestamp(timestamp=refresh_token_data.exp, tz=timezone.utc),
        )

        self.db.add(db_refresh_token)

        logger.info("User logged in successfully: %s", found_user.id)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user": found_user,
        }

    def revoke_refresh_token(
        self,
        refresh_token: str,
    ):
        try:
            refresh_token_data = decode_token(refresh_token)

            self.db.query(Refresh).filter(Refresh.jti == refresh_token_data.jti).delete(
                synchronize_session=False
            )

            logger.info("User logged out successfully: %s", refresh_token_data.sub)
        except HTTPException:
            logger.warning("Attempted logout with invalid token")

    def revoke_all_user_tokens(
        self,
        user_id: UUID,
    ):
        self.db.query(Refresh).filter(Refresh.user_id == user_id).delete(synchronize_session=False)

        logger.info("User logged out successfully: %s", user_id)

    def rotate_refresh_token(
        self,
        refresh_token: str,
    ):
        refresh_token_data = decode_token(refresh_token)

        if refresh_token_data.type != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        stmt = delete(Refresh).where(Refresh.jti == refresh_token_data.jti).returning(Refresh)
        result = self.db.execute(stmt)
        found_token = result.scalar_one_or_none()

        if found_token is None:
            self.db.query(Refresh).filter(Refresh.user_id == refresh_token_data.sub).delete(
                synchronize_session=False
            )
            logger.warning(
                "Invalid or reused refresh token. User ID: %s, JTI: %s",
                refresh_token_data.sub,
                refresh_token_data.jti,
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        if found_token.expires_at < datetime.now(timezone.utc):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)

        found_user = self.db.query(User).filter(User.id == found_token.user_id).first()

        if found_user is None:
            logger.warning("User not found: %s", found_token.user_id)
            raise HTTPException(status_code=401, detail="User not found.") from None

        new_access_token = create_access_token(found_user.id)

        new_refresh_token = create_refresh_token(found_token.user_id)
        new_refresh_token_data = decode_token(new_refresh_token)

        new_refresh_token_db = Refresh(
            user_id=found_token.user_id,
            expires_at=datetime.fromtimestamp(
                timestamp=new_refresh_token_data.exp, tz=timezone.utc
            ),
            jti=new_refresh_token_data.jti,
        )

        self.db.add(new_refresh_token_db)

        logger.info("Token refreshed successfully: %s", refresh_token_data.sub)
        return {
            "new_access_token": new_access_token,
            "new_refresh_token": new_refresh_token,
        }

    async def initiate_email_verification(
        self,
        user_id: UUID,
    ):
        user_email = await run_in_threadpool(
            lambda: self.db.query(User.email).filter(User.id == user_id).scalar()
        )
        if user_email is None:
            logger.warning("User not found: %s", user_id)
            raise HTTPException(status_code=404, detail="User not found") from None

        random_code = str(secrets.randbelow(900000) + 100000)
        hashed_code = hash_token(random_code)
        expire_time = datetime.now(timezone.utc) + timedelta(minutes=15)

        found_verification = (
            self.db.query(Verification).filter(Verification.user_id == user_id).first()
        )

        if found_verification:
            found_verification.code = hashed_code
            found_verification.expires_at = expire_time
        else:
            db_verification = Verification(
                user_id=user_id, code=hashed_code, expires_at=expire_time
            )
            self.db.add(db_verification)

        await self.email_service.send_verification_code(code=random_code, email=user_email)

        logger.info("Verification code sent for user_id: %s", user_id)

    def confirm_email(
        self,
        code: str,
        user_id: UUID,
    ):
        found_entry = (
            self.db
            .query(Verification)
            .filter(
                Verification.user_id == user_id,
                Verification.code == hash_token(code),
                Verification.expires_at > datetime.now(timezone.utc),
            )
            .first()
        )

        if found_entry is None:
            logger.warning("Invalid code or code has expired: %s", user_id)
            raise HTTPException(
                status_code=401, detail="Invalid code or code has expired"
            ) from None

        found_user = self.db.query(User).filter(User.id == user_id).first()

        if found_user is None:
            logger.warning("User not found: %s", user_id)
            raise HTTPException(status_code=404, detail="User not found") from None

        found_user.is_verified = True

        self.db.delete(found_entry)

        logger.info("Email verified successfully: %s", user_id)

    def request_password_reset(self, email: EmailStr, background_tasks: BackgroundTasks):
        found_user = self.db.query(User).filter(User.email == email).first()

        if found_user is None:
            logger.warning("User not found: %s", email)
            return

        self.db.query(PasswordReset).filter(PasswordReset.user_id == found_user.id).delete()

        reset_token = str(secrets.token_urlsafe(32))
        hashed_token = hash_token(reset_token)

        reset_link = f"{settings.FRONTEND_URL}/reset-password?token={reset_token}&email={email}"

        password_reset_db = PasswordReset(
            user_id=found_user.id,
            token=hashed_token,
        )

        background_tasks.add_task(self.email_service.send_reset_code, reset_link, email)

        self.db.add(password_reset_db)

        logger.info("Reset code sent for user_id: %s", found_user.id)

    def complete_password_reset(
        self,
        email: EmailStr,
        token: str,
        new_password: str,
    ):
        found_user = self.db.query(User).filter(User.email == email).first()
        if found_user is None:
            logger.warning("Password reset failed: user not found for email %s", email)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired reset token",
            )

        found_reset = (
            self.db
            .query(PasswordReset)
            .filter(
                PasswordReset.user_id == found_user.id,
                PasswordReset.token == hash_token(token),
                PasswordReset.expires_at > datetime.now(timezone.utc),
            )
            .first()
        )
        if found_reset is None:
            logger.warning(
                "Password reset failed: invalid or expired code for user_id %s", found_user.id
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid or expired reset token",
            )

        found_user.hashed_password = hash_password(new_password)
        self.db.delete(found_reset)
        self.revoke_all_user_tokens(found_user.id)

        logger.info("Password successfully reset for user_id: %s", found_user.id)

    def change_password(
        self,
        user_id: UUID,
        old_password: str,
        new_password: str,
    ):
        found_user = self.db.query(User).filter(User.id == user_id).first()
        if found_user is None:
            logger.warning("Password change failed: user_id %s not found", user_id)
            raise UserNotFoundError(user_id)

        if not verify_password(old_password, found_user.hashed_password):
            logger.warning(
                "Password change rejected: invalid old password for user_id: %s", user_id
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid old password",
            )

        found_user.hashed_password = hash_password(new_password)

        self.revoke_all_user_tokens(user_id)
        logger.info("Password successfully changed for user_id: %s", user_id)
