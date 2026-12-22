from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.endpoints.auth import router as auth_router
from app.api.v1.endpoints.health import router as health_router
from app.core.config import settings
from app.core.database import engine
from app.core.handlers import register_exception_handlers
from app.core.rate_limiter import limiter


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    await engine.dispose()


app = FastAPI(lifespan=lifespan)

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
    uvicorn.run("app.main:app", reload=True, port=8080, log_level="critical")
