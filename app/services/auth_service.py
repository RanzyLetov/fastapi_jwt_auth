import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID

from pydantic import EmailStr, SecretStr
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import (
    InvalidCredentialsError,
    InvalidOldPasswordError,
    InvalidResetTokenError,
    InvalidTokenError,
    InvalidVerificationCodeError,
    UserAlreadyExistsError,
    UserNotFoundError,
)
from app.core.logger import logger
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password_async,
    hash_token,
    verify_password_async,
)
from app.models.user import PasswordReset, Refresh, User, Verification
from app.schemas.token import RefreshTokenData


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create_user(
        self, username: str, first_name: str, email: str, password: SecretStr
    ):
        stmt = select(User).where(or_(User.email == email, User.username == username))
        existing_user = (await self.db.execute(stmt)).scalar_one_or_none()

        if existing_user:
            logger.warning(
                "Attempted to register with existing email/username: %s", email
            )
            raise UserAlreadyExistsError

        db_user = User(
            username=username,
            first_name=first_name,
            email=email,
            role="user",
            hashed_password=await hash_password_async(password.get_secret_value()),
        )

        self.db.add(db_user)

        try:
            await self.db.flush()
        except IntegrityError:
            raise UserAlreadyExistsError from None

        logger.info("User registered successfully: %s", db_user.id)

    async def authenticate_user(
        self,
        login: str,
        password: str,
    ):
        stmt = select(User).where(or_(User.username == login, User.email == login))

        found_user = (await self.db.execute(stmt)).scalar_one_or_none()

        if found_user is None:
            await verify_password_async(
                password=password,
                hashed_password=settings.DEFAULT_HASHED_PASSWORD,
            )
            logger.warning("Invalid email or password: %s", login)
            raise InvalidCredentialsError

        if not await verify_password_async(
            password=password, hashed_password=found_user.hashed_password
        ):
            logger.warning("Invalid email or password: %s", login)
            raise InvalidCredentialsError

        access_token = create_access_token(found_user.id)
        refresh_token = create_refresh_token(found_user.id)
        refresh_token_data = decode_token(refresh_token, RefreshTokenData)

        db_refresh_token = Refresh(
            user_id=found_user.id,
            jti=refresh_token_data.jti,
            expires_at=datetime.fromtimestamp(
                timestamp=refresh_token_data.exp, tz=timezone.utc
            ),
        )

        self.db.add(db_refresh_token)

        logger.info("User logged in successfully: %s", found_user.id)

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "user": found_user,
        }

    async def revoke_refresh_token(
        self,
        refresh_token: str,
    ):
        try:
            refresh_token_data = decode_token(refresh_token, RefreshTokenData)

            stmt = delete(Refresh).where(Refresh.jti == refresh_token_data.jti)
            await self.db.execute(stmt)

            logger.info("User logged out successfully: %s", refresh_token_data.sub)
        except InvalidTokenError:
            logger.warning("Attempted logout with invalid token")

    async def revoke_all_user_tokens(
        self,
        user_id: UUID,
    ):
        stmt = delete(Refresh).where(Refresh.user_id == user_id)
        await self.db.execute(stmt)

        logger.info("User logged out successfully: %s", user_id)

    async def rotate_refresh_token(
        self,
        refresh_token: str,
    ):
        refresh_token_data = decode_token(refresh_token, RefreshTokenData)

        stmt = (
            delete(Refresh)
            .where(Refresh.jti == refresh_token_data.jti)
            .returning(Refresh)
        )
        found_token = (await self.db.execute(stmt)).scalar_one_or_none()

        if found_token is None:
            del_stmt = delete(Refresh).where(Refresh.user_id == refresh_token_data.sub)
            await self.db.execute(del_stmt)
            await self.db.commit()

            logger.warning(
                "Invalid or reused refresh token. User ID: %s, JTI: %s",
                refresh_token_data.sub,
                refresh_token_data.jti,
            )
            raise InvalidTokenError

        if found_token.expires_at < datetime.now(timezone.utc):
            await self.db.commit()
            raise InvalidTokenError

        user_stmt = select(User).where(User.id == found_token.user_id)
        found_user = (await self.db.execute(user_stmt)).scalar_one_or_none()

        if found_user is None:
            await self.db.commit()
            logger.warning("User not found: %s", found_token.user_id)
            raise InvalidTokenError

        new_access_token = create_access_token(found_user.id)

        new_refresh_token = create_refresh_token(found_token.user_id)
        new_refresh_token_data = decode_token(new_refresh_token, RefreshTokenData)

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

    async def prepare_email_verification(self, user_id: UUID):
        email_stmt = select(User.email).where(User.id == user_id)
        user_email = (await self.db.execute(email_stmt)).scalar_one_or_none()

        if user_email is None:
            logger.warning("User not found: %s", user_id)
            raise UserNotFoundError(user_id)

        random_code = str(secrets.randbelow(900000) + 100000)
        hashed_code = hash_token(random_code)
        expire_time = datetime.now(timezone.utc) + timedelta(minutes=15)

        ver_stmt = select(Verification).where(Verification.user_id == user_id)
        found_verification = (await self.db.execute(ver_stmt)).scalar_one_or_none()

        if found_verification:
            found_verification.code = hashed_code
            found_verification.expires_at = expire_time
        else:
            db_verification = Verification(
                user_id=user_id, code=hashed_code, expires_at=expire_time
            )
            self.db.add(db_verification)

        logger.info("Verification code prepared (queued) for user_id=%s", user_id)
        return random_code, user_email

    async def confirm_email(
        self,
        code: str,
        user_id: UUID,
    ):
        ver_stmt = select(Verification).where(
            Verification.user_id == user_id,
            Verification.code == hash_token(code),
            Verification.expires_at > datetime.now(timezone.utc),
        )
        found_entry = (await self.db.execute(ver_stmt)).scalar_one_or_none()

        if found_entry is None:
            logger.warning("Invalid code or code has expired: %s", user_id)
            raise InvalidVerificationCodeError

        await self.db.delete(found_entry)

        user_stmt = select(User).where(User.id == user_id)
        found_user = (await self.db.execute(user_stmt)).scalar_one_or_none()

        if found_user is None:
            logger.warning("User not found: %s", user_id)
            raise UserNotFoundError(user_id)

        found_user.is_verified = True

        logger.info("Email verified successfully: %s", user_id)

    async def request_password_reset(self, email: EmailStr):
        user_stmt = select(User).where(User.email == email)
        found_user = (await self.db.execute(user_stmt)).scalar_one_or_none()

        if found_user is None:
            logger.warning("User not found: %s", email)
            return None

        del_stmt = delete(PasswordReset).where(PasswordReset.user_id == found_user.id)
        await self.db.execute(del_stmt)

        reset_token = str(secrets.token_urlsafe(32))
        hashed_token = hash_token(reset_token)

        reset_link = (
            f"{settings.FRONTEND_URL}/reset-password?token={reset_token}&email={email}"
        )

        password_reset_db = PasswordReset(
            user_id=found_user.id,
            token=hashed_token,
        )

        self.db.add(password_reset_db)

        logger.info(
            "Password reset code prepared (queued) for user_id=%s", found_user.id
        )

        return reset_link, email

    async def complete_password_reset(
        self,
        email: EmailStr,
        token: str,
        new_password: SecretStr,
    ):
        user_stmt = select(User).where(User.email == email)
        found_user = (await self.db.execute(user_stmt)).scalar_one_or_none()

        if found_user is None:
            logger.warning("Password reset failed: user not found for email %s", email)
            raise InvalidResetTokenError

        reset_stmt = select(PasswordReset).where(
            PasswordReset.user_id == found_user.id,
            PasswordReset.token == hash_token(token),
            PasswordReset.expires_at > datetime.now(timezone.utc),
        )
        found_reset = (await self.db.execute(reset_stmt)).scalar_one_or_none()
        if found_reset is None:
            logger.warning(
                "Password reset failed: invalid or expired code for user_id %s",
                found_user.id,
            )
            raise InvalidResetTokenError

        found_user.hashed_password = await hash_password_async(
            new_password.get_secret_value()
        )
        await self.db.delete(found_reset)
        await self.revoke_all_user_tokens(found_user.id)

        logger.info("Password successfully reset for user_id: %s", found_user.id)

    async def change_password(
        self,
        user_id: UUID,
        old_password: SecretStr,
        new_password: SecretStr,
    ):
        user_stmt = select(User).where(User.id == user_id)
        found_user = (await self.db.execute(user_stmt)).scalar_one_or_none()

        if found_user is None:
            logger.warning("Password change failed: user_id %s not found", user_id)
            raise UserNotFoundError(user_id)

        if not await verify_password_async(
            old_password.get_secret_value(), found_user.hashed_password
        ):
            logger.warning(
                "Password change rejected: invalid old password for user_id: %s",
                user_id,
            )
            raise InvalidOldPasswordError

        found_user.hashed_password = await hash_password_async(
            new_password.get_secret_value()
        )

        await self.revoke_all_user_tokens(user_id)
        logger.info("Password successfully changed for user_id: %s", user_id)
