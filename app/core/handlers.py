from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded

from app.core.exceptions import AppException
from app.core.rate_limiter import _rate_limit_exceeded_handler


def register_exception_handlers(app: FastAPI) -> None:

    @app.exception_handler(AppException)
    async def app_exception_handler(request: Request, exc: AppException):
        return JSONResponse(
            status_code=exc.status_code, content={"detail": exc.message}
        )

    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
