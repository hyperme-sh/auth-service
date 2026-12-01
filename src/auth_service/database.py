"""Own the fixed PostgreSQL connection pool for one Auth process."""
from contextlib import asynccontextmanager
import os

from controlplane_db.session import normalize_database_url
from sqlalchemy.ext.asyncio import create_async_engine


@asynccontextmanager
async def runtime_engine(owner_url: str | None):
    limit = os.environ.get("AUTH_DB_POOL_LIMIT", "2")
    if limit not in {"1", "2"}:
        raise ValueError("Auth requires one or two PostgreSQL connections")
    if not owner_url:
        yield None
        return
    engine = create_async_engine(
        normalize_database_url(owner_url),
        pool_size=int(limit),
        max_overflow=0,
        pool_pre_ping=True,
    )
    try:
        yield engine
    finally:
        await engine.dispose()
