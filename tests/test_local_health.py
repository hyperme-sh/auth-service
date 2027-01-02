from unittest.mock import AsyncMock

import httpx
from auth_service import transaction
from auth_service.app import create_app
from auth_service.health import LIVENESS_PATH, READINESS_PATH


async def test_probes_skip_tenant_and_bound_plane_dependency(monkeypatch):
    app = create_app()
    resolve = AsyncMock(side_effect=AssertionError("Unexpected tenant lookup"))
    monkeypatch.setattr(transaction, "resolve_tenant", resolve)
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.example")
    monkeypatch.setenv("PLANE_AUTH_ISSUANCE_TOKEN", "fixture")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="https://auth.example") as client:
        real = httpx.AsyncClient
        def respond(request):
            assert request.url == "https://plane.example/api/v1/hypermesh/internal/auth/issuances/ready"
            assert request.headers["authorization"] == "Bearer fixture"
            return httpx.Response(status)

        for status in (204, 200, 403, 503):
            transport = httpx.MockTransport(respond)
            monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=transport, **kw))
            assert (await client.get(LIVENESS_PATH)).status_code == 200
            assert (await client.get(READINESS_PATH)).status_code == (200 if status == 204 else 503)
        def timed_out(request):
            raise TimeoutError

        transport = httpx.MockTransport(timed_out)
        monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=transport, **kw))
        assert (await client.get(READINESS_PATH)).status_code == 503
        monkeypatch.delenv("PLANE_AUTH_ISSUANCE_TOKEN")
        assert (await client.get(READINESS_PATH)).status_code == 503
    resolve.assert_not_awaited()
