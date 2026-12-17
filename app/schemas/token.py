from typing import Literal
from uuid import UUID

from pydantic import BaseModel


class TokenData(BaseModel):
    sub: UUID
    exp: int
    iat: int
    jti: str


class AccessTokenData(TokenData):
    type: Literal["access"]


class RefreshTokenData(TokenData):
    type: Literal["refresh"]


class TokenRefresh(BaseModel):
    access_token: str
