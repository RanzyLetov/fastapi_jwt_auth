from uuid import UUID


class AppException(Exception):
    status_code = 500
    message = "Internal server error"

    def __init__(self, message: str | None = None):
        if message is not None:
            self.message = message
        super().__init__(self.message)


class InfrastructureException(AppException):
    status_code = 503


class EmailDeliveryError(InfrastructureException):
    pass


class UserNotFoundError(AppException):
    status_code = 401

    def __init__(self, user_id: UUID):
        self.user_id = user_id
        super().__init__(f"User with ID {user_id} was not found")


class UserAlreadyExistsError(AppException):
    status_code = 409
    message = "Email or username already exists"


class InvalidTokenError(AppException):
    status_code = 401
    message = "Could not validate credentials"


class InvalidResetTokenError(AppException):
    status_code = 400
    message = "Invalid or expired reset token"


class InvalidCredentialsError(AppException):
    status_code = 401
    message = "Invalid email or password"


class InvalidVerificationCodeError(AppException):
    status_code = 401
    message = "Invalid code or code has expired"


class InvalidOldPasswordError(AppException):
    status_code = 400
    message = "Invalid old password"


class EmailNotVerifiedError(AppException):
    status_code = 403
    message = "Email not verified"


class PermissionDeniedError(AppException):
    status_code = 403
    message = "Not enough permissions"
