"""Auth needs zero database connections, even with multiple replicas."""
from asgi_lifespan import LifespanManager
import httpx
from controlplane_tenancy.marketplace import MARKETPLACE_TENANT_ID
from auth_service.app import create_app


async def test_replicas_start_without_database(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    for _ in range(2):
        app = create_app()
        async with LifespanManager(app):
            assert not hasattr(app.state, "async_engine")
            assert not hasattr(app.state, "session_maker")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="https://auth.example") as client:
                response = await client.get("/auth/enrollment/marketplace")
                assert response.json() == {"tenant_id": str(MARKETPLACE_TENANT_ID)}
