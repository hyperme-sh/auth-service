"""Auth's runtime connection contract, including the two-replica budget in CI."""
import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch
from uuid import uuid4

import httpx
import pytest
from asgi_lifespan import LifespanManager
from controlplane_tenancy.marketplace import MARKETPLACE_TENANT_ID
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from auth_service import deps, identity_owner, routes, transaction
from auth_service.app import create_app
from auth_service.database import runtime_engine
from auth_service.tenant_switch import TenantSwitchGrant
from controlplane_api.config import settings


async def test_marketplace_private_hostname_does_not_open_a_database_session(monkeypatch):
    session = Mock(connection=AsyncMock(), execute=AsyncMock(), commit=AsyncMock(), rollback=AsyncMock())

    @asynccontextmanager
    async def session_maker():
        yield session

    monkeypatch.setattr(transaction, "is_tenancy_enabled", lambda: True)
    monkeypatch.setattr(transaction.event, "listen", Mock())
    app = create_app(enable_db_middleware=False)
    app.add_middleware(transaction.AuthTransactionMiddleware)
    app.state.session_maker = session_maker
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="https://auth-revision.internal.example.invalid") as client:
        response = await client.get("/auth/enrollment/marketplace")
    assert response.status_code == 200
    assert response.json() == {"tenant_id": str(MARKETPLACE_TENANT_ID)}
    session.connection.assert_not_awaited()
    session.execute.assert_not_awaited()
    session.commit.assert_awaited_once()


@pytest.fixture
def capped_auth_database(auth_postgres_url):
    role = "auth_budget_" + uuid4().hex
    password = uuid4().hex
    url = make_url(auth_postgres_url)
    admin = create_engine(url.set(drivername="postgresql+psycopg"))
    try:
        with admin.begin() as db:
            db.exec_driver_sql(f'CREATE ROLE "{role}" LOGIN PASSWORD \'{password}\' NOSUPERUSER NOBYPASSRLS CONNECTION LIMIT 4')
            db.exec_driver_sql(f'CREATE SCHEMA "{role}" AUTHORIZATION "{role}"')
            db.exec_driver_sql(f'ALTER ROLE "{role}" SET search_path TO "{role}"')
            db.exec_driver_sql(f'SET LOCAL ROLE "{role}"')
            db.exec_driver_sql(f'SET LOCAL search_path TO "{role}"')
            fixtures = Path(__file__).with_name("fixtures")
            for name in (
                "auth-budget/0001.sql", "auth-budget/0003_token_issuance.sql",
            ):
                db.exec_driver_sql((fixtures / name).read_text())
        yield url.set(username=role, password=password), admin
    finally:
        with admin.begin() as db:
            db.exec_driver_sql(f'DROP SCHEMA IF EXISTS "{role}" CASCADE')
            db.exec_driver_sql(f'DROP ROLE IF EXISTS "{role}"')
        admin.dispose()


async def test_two_auth_replicas_share_their_four_connections(capped_auth_database, monkeypatch):
    url, admin = capped_auth_database
    tenant = str(uuid4())
    dsn = url.render_as_string(hide_password=False)
    monkeypatch.setattr(settings, "database_url", dsn)
    monkeypatch.setenv("DATABASE_URL", dsn)
    monkeypatch.delenv("AUTH_DB_POOL_LIMIT", raising=False)
    monkeypatch.delenv("STARTUP_IDENTITY_ENABLED", raising=False)
    monkeypatch.setattr(settings, "api_key_exchange_jwt_secret", "auth-budget-test-fixture-signing-key-" + uuid4().hex)
    monkeypatch.setattr(routes, "authorize_tenant_switch", AsyncMock(return_value=TenantSwitchGrant(role_name="user")))
    monkeypatch.setattr(identity_owner, "call", AsyncMock(return_value=None))
    monkeypatch.setattr(transaction, "is_tenancy_enabled", lambda: True)
    replicas = [create_app(), create_app()]
    work = []

    async with AsyncExitStack() as stack:
        for index, app in enumerate(replicas):
            subject = f"auth-budget-fixture-{index}"
            app.dependency_overrides[deps.get_access_token_claims] = lambda subject=subject: {
                "sub": subject, "email": f"{subject}@example.invalid",
            }
            await stack.enter_async_context(LifespanManager(app))
            assert app.state.async_engine.pool.size() == 2
            client = await stack.enter_async_context(httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=f"https://auth-budget-{index}.internal.example.invalid",
            ))
            for _ in range(3):
                work.extend((
                    client.get("/api/v1/health/"),
                    client.get("/auth/enrollment/marketplace"),
                    client.post("/auth/switch-tenant", json={"tenant_id": tenant}),
                ))

        async with asyncio.timeout(15):
            replies = await asyncio.gather(*work)
        assert all(reply.status_code == 200 for reply in replies), [(reply.url.path, reply.status_code) for reply in replies]
        assert all(reply.json().get("access_token") for reply in replies if reply.url.path == "/auth/switch-tenant")
        assert all(reply.json() == {"tenant_id": str(MARKETPLACE_TENANT_ID)} for reply in replies
                   if reply.url.path == "/auth/enrollment/marketplace")
        with admin.connect() as db:
            events = db.scalar(text(f'SELECT count(*) FROM "{url.username}".service_outbox WHERE tenant_id=:tenant'),
                               {"tenant": tenant})
        assert events >= 2


async def test_canary_uses_the_normal_auth_pool_without_an_extra_login(monkeypatch):
    owner = "postgresql+asyncpg://db.invalid/auth"
    monkeypatch.setattr(settings, "database_url", owner)
    monkeypatch.setenv("AUTH_DB_POOL_LIMIT", "2")
    engine = Mock(dispose=AsyncMock())
    app = create_app()
    with patch("auth_service.database.create_async_engine", return_value=engine) as factory:
        async with LifespanManager(app):
            assert app.state.async_engine is engine
        factory.assert_called_once_with(owner, pool_size=2, max_overflow=0, pool_pre_ping=True)
    engine.dispose.assert_awaited_once()


async def test_invalid_connection_limit_refuses_to_open_a_pool(monkeypatch):
    monkeypatch.setenv("AUTH_DB_POOL_LIMIT", "3")
    with pytest.raises(ValueError), patch("auth_service.database.create_async_engine") as factory:
        async with runtime_engine("postgresql://db.invalid/auth"):
            pytest.fail("Invalid pool limit was accepted")
    factory.assert_not_called()
