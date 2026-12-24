import os
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.health import router as health_router
from app.core.config import settings
from app.core.database import engine
from app.core.handlers import register_exception_handlers
from app.core.logger import logger
from app.core.rate_limiter import limiter


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await engine.dispose()


if (
    settings.RATE_LIMIT_STORAGE_URI.startswith("memory://")
    and int(os.getenv("WEB_CONCURRENCY", "1")) > 1
):
    logger.warning(
        "Rate limiting uses in-memory storage; limits are not shared across "
        "workers. Set RATE_LIMIT_STORAGE_URI=redis://... or run a single worker."
    )


app = FastAPI(lifespan=lifespan)

# Apply trusted proxy headers at the app level so they work no matter how the
# ASGI server is launched (uvicorn CLI, gunicorn, fastapi run, __main__).
app.add_middleware(
    ProxyHeadersMiddleware,
    trusted_hosts=(
        "*"
        if settings.FORWARDED_ALLOW_IPS.strip() == "*"
        else [
            ip.strip() for ip in settings.FORWARDED_ALLOW_IPS.split(",") if ip.strip()
        ]
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type"],
    allow_credentials=True,
)

app.state.limiter = limiter

register_exception_handlers(app)

app.include_router(health_router)
app.include_router(auth_router, prefix="/api")


if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        reload=True,
        port=8080,
        log_level="critical",
        proxy_headers=True,
        forwarded_allow_ips=settings.FORWARDED_ALLOW_IPS,
    )
