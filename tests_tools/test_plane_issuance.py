import hashlib
import json
from uuid import uuid4

import httpx
import pytest

from auth_service.plane_issuance import Issuance, PlaneUnavailable, endpoint


@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [True, False])
async def test_one_request_per_token(monkeypatch, scoped):
    monkeypatch.delenv("HYPERMESH_PLANE_URL", raising=False)
    monkeypatch.setenv("PLANE_SERVICE_URL", "https://plane.example")
    monkeypatch.setenv("PLANE_AUTH_ISSUANCE_TOKEN", "fixture")
    batch = Issuance()
    tenant = uuid4() if scoped else None
    calls = []
    for kind in ("auth.login.success.v1", "auth.token.issued.v1"):
        batch.add(token="private-token", tenant_id=tenant, event_type=kind, payload={"subject": "user"})

    def respond(request):
        calls.append(request)
        assert str(request.url) == "https://plane.example/api/v1/hypermesh/internal/auth/issuances"
        assert request.headers["authorization"] == "Bearer fixture"
        assert b"private-token" not in request.content
        body = json.loads(request.content)
        assert body["token_sha256"] == hashlib.sha256(b"private-token").hexdigest()
        assert len(body["events"]) == (2 if scoped else 0)
        return httpx.Response(200, json={"issuance_id": str(batch.operation),
                                         "event_ids": list(map(str, batch.ids))})

    client = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=httpx.MockTransport(respond), **kw))
    await batch.commit()
    assert len(calls) == 1


@pytest.mark.parametrize("url", ["http://external.example", "https://user@plane.example", "https://plane.example/?q=x"])
def test_invalid_origin(monkeypatch, url):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", url)
    monkeypatch.setenv("PLANE_AUTH_ISSUANCE_TOKEN", "fixture")
    with pytest.raises(PlaneUnavailable):
        endpoint()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [200, 302, 409, 503])
async def test_requires_matching_confirmation(monkeypatch, status):
    monkeypatch.setenv("HYPERMESH_PLANE_URL", "https://plane.example")
    monkeypatch.setenv("PLANE_AUTH_ISSUANCE_TOKEN", "fixture")
    batch = Issuance()
    batch.add(token="private-token", tenant_id=None, event_type="auth.token.issued.v1", payload={})
    client = httpx.AsyncClient
    transport = httpx.MockTransport(lambda request: httpx.Response(status, json={}))
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client(transport=transport, **kw))
    with pytest.raises(PlaneUnavailable):
        await batch.commit()
