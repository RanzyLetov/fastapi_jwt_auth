from typing import Annotated

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Cookie,
    Depends,
    Request,
    Response,
)
from fastapi.security import OAuth2PasswordRequestForm

from app.api.v1.dependencies import (
    get_auth_service,
    get_email_service,
    require_access_token,
    require_verified_user,
)
from app.core.config import settings
from app.core.exceptions import InvalidTokenError
from app.core.logger import logger
from app.core.rate_limiter import limiter
from app.schemas.token import AccessTokenData, TokenRefresh
from app.schemas.user import (
    ChangePassword,
    ForgotPassword,
    MessageResponse,
    ResetPassword,
    User,
    UserRegister,
    UserResponse,
    UserVerify,
)
from app.services.auth_service import AuthService
from app.services.email_service import EmailService

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register")
@limiter.limit("5/hour")
async def register(
    request: Request,
    payload: UserRegister,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.create_user(
        username=payload.username,
        first_name=payload.first_name,
        email=payload.email,
        password=payload.password,
    )

    return MessageResponse(message="Registration successful.")


@router.post("/login")
@limiter.limit("5/minute")
async def login(
    request: Request,
    response: Response,
    payload: Annotated[OAuth2PasswordRequestForm, Depends()],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserResponse:
    result = await service.authenticate_user(
        login=payload.username,
        password=payload.password,
    )

    response.set_cookie(
        key="refresh_token",
        value=result["refresh_token"],
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
    )

    return UserResponse(
        access_token=result["access_token"], user=User.model_validate(result["user"])
    )


@router.post("/logout")
async def logout(
    response: Response,
    service: Annotated[AuthService, Depends(get_auth_service)],
    refresh_token: str | None = Cookie(None),
) -> MessageResponse:
    if refresh_token:
        await service.revoke_refresh_token(refresh_token=refresh_token)

    response.delete_cookie(
        key="refresh_token",
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
    )

    return MessageResponse(message="Successfully logged out.")


@router.post("/logout-all")
async def logout_all(
    response: Response,
    token_data: Annotated[AccessTokenData, Depends(require_verified_user)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.revoke_all_user_tokens(user_id=token_data.sub)

    response.delete_cookie(
        key="refresh_token",
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
    )

    return MessageResponse(message="Successfully logged out.")


@router.post("/refresh")
async def refresh(
    response: Response,
    service: Annotated[AuthService, Depends(get_auth_service)],
    refresh_token: str | None = Cookie(None),
) -> TokenRefresh:
    if refresh_token is None:
        logger.warning("Refresh token not found in cookies")
        raise InvalidTokenError from None

    result = await service.rotate_refresh_token(refresh_token=refresh_token)

    response.set_cookie(
        key="refresh_token",
        value=result["new_refresh_token"],
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
    )

    return TokenRefresh(access_token=result["new_access_token"])


@router.post("/resend-code")
@limiter.limit("5/hour")
async def send_verification_code(
    request: Request,
    background_tasks: BackgroundTasks,
    token_data: Annotated[AccessTokenData, Depends(require_access_token)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    email_service: Annotated[EmailService, Depends(get_email_service)],
) -> MessageResponse:
    code, user_email = await auth_service.prepare_email_verification(token_data.sub)
    background_tasks.add_task(
        email_service.send_verification_email,
        code=code,
        email=user_email,
    )
    logger.info("Verification email queued for user_id=%s", token_data.sub)
    return MessageResponse(message="Verification code sent to your email.")


@router.post("/verify-email")
@limiter.limit("5/minute")
async def verify_email(
    request: Request,
    payload: UserVerify,
    token_data: Annotated[AccessTokenData, Depends(require_access_token)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.confirm_email(code=payload.code, user_id=token_data.sub)

    return MessageResponse(message="Email successfully verified.")


@router.post("/forgot-password")
@limiter.limit("3/hour")
async def forgot_password(
    request: Request,
    payload: ForgotPassword,
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    email_service: Annotated[EmailService, Depends(get_email_service)],
    background_tasks: BackgroundTasks,
) -> MessageResponse:
    reset_data = await auth_service.request_password_reset(payload.email)

    if reset_data is not None:
        reset_link, email = reset_data
        background_tasks.add_task(email_service.send_reset_email, reset_link, email)

    return MessageResponse(
        message="If the email is registered, a password reset code has been sent."
    )


@router.post("/reset-password")
@limiter.limit("5/minute")
async def reset_password(
    request: Request,
    payload: ResetPassword,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.complete_password_reset(
        token=payload.token,
        email=payload.email,
        new_password=payload.password,
    )

    return MessageResponse(message="Password has been successfully reset.")


@router.post("/change-password")
@limiter.limit("3/hour")
async def change_password(
    request: Request,
    payload: ChangePassword,
    token_data: Annotated[AccessTokenData, Depends(require_verified_user)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> MessageResponse:
    await service.change_password(
        user_id=token_data.sub,
        old_password=payload.old_password,
        new_password=payload.password,
    )

    return MessageResponse(message="Password has been successfully changed.")
