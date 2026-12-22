from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.v1.dependencies import get_health_service
from app.services.health_service import HealthService

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("/live")
async def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
async def ready(
    response: Response,
    service: Annotated[HealthService, Depends(get_health_service)],
) -> dict[str, str]:
    db_status: bool = await service.get_db_status()
    if not db_status:
        response.status_code = 503
        return {"status": "unavailable"}
    return {"status": "ok"}
