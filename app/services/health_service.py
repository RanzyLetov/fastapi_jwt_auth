import asyncio

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logger import logger


class HealthService:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_db_status(self) -> bool:
        try:
            await asyncio.wait_for(self.db.execute(text("SELECT 1")), timeout=2.0)
        except (SQLAlchemyError, OSError, TimeoutError) as exc:
            logger.debug("Database readiness check failed: %s", exc)
            return False
        return True
