"""Native agent protocol against mock ACL and Storage transports."""
import asyncio
import base64
import hashlib
import json
from secrets import token_hex
from types import SimpleNamespace
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi.testclient import TestClient

from auth_service import squad_agent as agent
from auth_service.app import create_app
from auth_service.plane_issuance import Issuance, PlaneUnavailable

ROOT = "/auth/squad-agent/"
AUDIENCE = "https://s3r.ch"


def encoded(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def identity(key):
    raw = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)[1:]
    return encoded(raw[:48]) + "." + encoded(raw[48:]), raw.hex()


def sign(token, key):
    # SociACL signForumRecord wire format used by the native Squad client.
    payload = json.dumps(token)
    fields = ["sociacl-forum-signature-v1/ES384", identity(key)[0], payload]
    wire = b"".join(len(s).to_bytes(4, "little") + s.encode() for s in fields)
    r, s = utils.decode_dss_signature(key.sign(wire, ec.ECDSA(hashes.SHA384())))
    low_s = min(s, key.curve.group_order - s)
    compact = encoded(r.to_bytes(48, "big") + low_s.to_bytes(48, "big"))
    return f"SociACL.forum.v1.ES384.{compact}.{payload}"


@pytest.fixture
def squad(monkeypatch):
    tenant, source, access = str(uuid4()), str(uuid4()), token_hex(32)
    settings = dict(S3RCH_SPANOPTICON_TENANT_ID=tenant, S3RCH_AGENT_SOURCE_ID=source,
                    S3RCH_AGENT_EDGE_ORIGIN="https://edge.example", S3RCH_AGENT_AUDIENCE=AUDIENCE,
                    S3RCH_AGENT_SIGNING_SECRET=token_hex(32), S3RCH_SERVICE_CREDENTIAL=access,
                    S3RCH_AGENT_FORUM_SCOPE="squad")
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    owner, raw = identity(ec.generate_private_key(ec.SECP384R1()))
    key = ec.generate_private_key(ec.SECP384R1())
    forum = "forum_p_" + raw + "_" + token_hex(16)
    selector = dict(forum=forum, delegationId=token_hex(32))
    state = SimpleNamespace(key=key, owner=owner, selector=selector, forum=forum, used=set(), requests=[],
                            override={}, expires=agent._now() + 180, revoked=False, replay_status=204)

    def upstream(request):
        assert request.method == "POST" and request.url.host == "edge.example"
        assert request.headers["x-tenant-id"] == tenant and request.headers["x-api-key"] == access
        state.requests.append(request.url.path)
        if request.url.path == "/api/v1/acl/sociacl/agent-authority/read":
            assert json.loads(request.content) == selector
            if state.revoked:
                return httpx.Response(403)
            grant = dict(version=1, tenant=tenant, source=source, scope="squad", audience=AUDIENCE,
                         evaluatedAt=agent._now(), **selector, agent=identity(key)[0], principal=owner,
                         scopes=["forum:read", "squad:artifact:write"], expiresAt=state.expires)
            return httpx.Response(200, json=grant | state.override)
        assert request.url.path.startswith("/api/v1/storage/replays/" + agent.settings().namespace + "/")
        assert request.content == b"" and request.headers["content-length"] == "0"
        assert agent._now() < int(request.headers["x-replay-expires-at"]) <= agent._now() + 60
        nonce = request.url.path.split("/")[-1]
        assert agent.HEX.fullmatch(nonce)
        if nonce in state.used:
            return httpx.Response(409)
        state.used.add(nonce)
        return httpx.Response(state.replay_status)

    state.issued = []
    state.available = True

    async def commit(batch):
        if batch.body:
            state.issued.append(batch.body)
            if not state.available:
                raise PlaneUnavailable

    monkeypatch.setattr(Issuance, "commit", commit)
    client_type = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: client_type(transport=httpx.MockTransport(upstream), **kw))
    with TestClient(create_app()) as client:
        state.post = lambda action, body, **kw: client.post(ROOT + action, json=body, **kw)
        state.request = selector | dict(scopes=["forum:read"])
        yield state


def proof(squad):
    response = squad.post("challenge", squad.request)
    assert response.status_code == 200 and "no-store" in response.headers["cache-control"]
    token = response.json()["challenge"]
    return dict(challenge=token, forum=squad.forum, signature=sign(token, squad.key))


def test_single_use_scoped_exchange(squad):
    body = proof(squad)
    response = squad.post("exchange", body)
    assert response.status_code == 200
    session = response.json()
    assert session["tokenType"] == "Bearer" and "no-store" in response.headers["cache-control"]
    claims = jwt.decode(session["token"], agent.settings().secret, algorithms=["HS256"],
                        issuer=agent.ISSUER, audience=AUDIENCE)
    assert claims["purpose"] == agent.SESSION and claims["sub"] == identity(squad.key)[0]
    assert claims["principal"] == squad.owner and claims["forum"] == squad.forum
    assert claims["exp"] == squad.expires and claims["scopes"] == ["forum:read"]
    assert squad.issued == [{
        "tenant_id": agent.settings().tenant,
        "token_sha256": hashlib.sha256(session["token"].encode()).hexdigest(),
        "events": [{"event_type": agent.AUTH_TOKEN_ISSUED_V1, "payload": {
            "subject": claims["sub"], "grant_type": "squad_agent", "client_id": AUDIENCE,
        }}],
    }]
    assert len(squad.used) == 1 and len(squad.requests) == 3
    assert squad.post("exchange", body).status_code == 403
    assert squad.post("exchange", dict(body, challenge=session["token"],
                                       signature=sign(session["token"], squad.key))).status_code == 403


@pytest.mark.parametrize("change", [
    {"audience": "https://test.s3r.ch"}, {"tenant": "foreign"}, {"source": "other"},
    {"forum": "foreign"}, {"delegationId": "a"*64}, {"evaluatedAt": 1}, {"scopes": []},
    {"expiresAt": 1}, {"agent": "invalid"}, {"principal": "invalid"},
])
def test_recheck_after_consumption(squad, change):
    body = proof(squad)
    squad.override = change
    assert squad.post("exchange", body).status_code == 403
    assert len(squad.used) == 1


def test_revoked_after_challenge(squad):
    body = proof(squad)
    squad.revoked = True
    assert squad.post("exchange", body).status_code == 403
    assert squad.post("challenge", squad.request).status_code == 403


def test_wrong_signer_forum_origin_and_expiry(squad, monkeypatch):
    body = proof(squad)
    other = ec.generate_private_key(ec.SECP384R1())
    wrong = dict(body, signature=sign(body["challenge"], other))
    assert squad.post("exchange", wrong).status_code == 403
    assert squad.post("exchange", dict(body, forum=squad.forum[:-32] + token_hex(16))).status_code == 403
    monkeypatch.setenv("S3RCH_AGENT_AUDIENCE", "https://test.s3r.ch")
    assert squad.post("exchange", body).status_code == 403
    monkeypatch.setenv("S3RCH_AGENT_AUDIENCE", AUDIENCE)
    later = agent._now() + 61
    monkeypatch.setattr(agent, "_now", lambda: later)
    assert squad.post("exchange", body).status_code == 403
    assert not squad.used


def test_invalid_client_and_unavailable_replay(squad, monkeypatch):
    assert squad.post("challenge", squad.request, headers={"Origin": AUDIENCE}).status_code == 403
    assert squad.post("challenge", dict(squad.request, scopes=["*"])).status_code == 403
    assert squad.post("challenge", dict(squad.request, tenant="mine")).status_code == 400
    assert squad.post("challenge", dict(squad.request, forum="a"*25000)).status_code == 413
    assert not squad.requests
    body = proof(squad)
    squad.replay_status = 503
    assert squad.post("exchange", body).status_code == 503
    monkeypatch.delenv("S3RCH_AGENT_SIGNING_SECRET")
    assert squad.post("challenge", squad.request).status_code == 503


def test_withhold_agent_session_without_plane(squad):
    squad.available = False
    body = proof(squad)
    response = squad.post("exchange", body)
    assert response.status_code == 503 and "token" not in response.json()
    assert len(squad.issued) == 1
    assert squad.post("exchange", body).status_code == 403


def test_body_stream_does_not_hold_work_capacity(squad):
    async def exercise():
        capacity = asyncio.Semaphore(1)

        async def stream():
            assert not capacity.locked()
            yield json.dumps(squad.request).encode()
            assert not capacity.locked()

        request = SimpleNamespace(
            app=SimpleNamespace(state=SimpleNamespace(agent_slots=capacity)),
            stream=stream, query_params={}, headers={"content-type": "application/json"},
        )
        assert (await agent.challenge(request)).status_code == 200
        assert not capacity.locked()

    asyncio.run(exercise())


@pytest.mark.parametrize("age,remaining,status", [
    (-1, 60, 403), (0, 60, 200), (9, 60, 200), (10, 60, 403), (9, 0, 403),
])
def test_squad_decision_age_and_expiry(squad, monkeypatch, age, remaining, status):
    now = agent._now()
    monkeypatch.setattr(agent, "_now", lambda: now)
    squad.override = {"evaluatedAt": now - age, "expiresAt": now + remaining}
    assert squad.post("challenge", squad.request).status_code == status
