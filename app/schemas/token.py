from uuid import UUID

from pydantic import BaseModel


class TokenData(BaseModel):
    sub: UUID
    exp: int
    iat: int
    type: str
    jti: str


class AccessTokenData(TokenData): ...


class RefreshTokenData(TokenData): ...


class TokenRefresh(BaseModel):
    access_token: str
