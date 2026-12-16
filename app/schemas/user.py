import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, Self
from uuid import UUID, uuid4

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    model_validator,
)


def validate_password_chars(password: SecretStr) -> SecretStr:
    if not bool(re.fullmatch(r"[!-~]+", password.get_secret_value())):
        raise ValueError("Invalid characters in password")
    return password


PasswordStr = Annotated[
    SecretStr, Field(min_length=8, max_length=32), AfterValidator(validate_password_chars)
]


class PasswordConfirmMixin(BaseModel):
    password: PasswordStr
    password_confirm: PasswordStr

    @model_validator(mode="after")
    def check_passwords_match(self) -> Self:
        if self.password != self.password_confirm:
            raise ValueError("Passwords do not match")
        return self


class User(BaseModel):
    username: str
    first_name: str
    email: EmailStr

    is_verified: bool = False
    role: str = "user"
    id: UUID = Field(default_factory=lambda: uuid4())
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = ConfigDict(from_attributes=True)


class UserInDB(User):
    hashed_password: str


class UserRegister(PasswordConfirmMixin):
    username: str
    first_name: str
    email: EmailStr


class UserResponse(BaseModel):
    access_token: str
    user: User


class UserRefreshInDBSchema(BaseModel):
    user_id: str
    expires_at: datetime

    jti: str = Field(default_factory=lambda: str(uuid4()))


class UserVerificationInDB(BaseModel):
    user_id: str
    code: str
    expires_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=15)
    )


class UserVerify(BaseModel):
    code: str


class ForgotPassword(BaseModel):
    email: EmailStr


class ResetPassword(PasswordConfirmMixin):
    token: str
    email: EmailStr


class ChangePassword(PasswordConfirmMixin):
    old_password: SecretStr


class MessageResponse(BaseModel):
    message: str
