"""Stateless, forum-bound Squad agent proof exchange."""
import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
import re
import secrets
import time
from uuid import UUID

import httpx
import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from auth_service import outbox
from controlplane_api.event_types import AUTH_TOKEN_ISSUED_V1

router = APIRouter(prefix="/auth/squad-agent")
PRIVATE = {"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"}
ISSUER = "https://spanopticon.internal/squad-agent"
CHALLENGE = "squad-agent-challenge-v1"
SESSION = "squad-agent-session-v1"
ALLOWED = {"forum:read", "squad:artifact:write", "squad:visor-companion:resolve"}
ORIGINS = {"https://s3r.ch", "https://www.s3r.ch", "https://test.s3r.ch"}
KEY = re.compile(r"[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}")
HEX = re.compile("[0-9a-f]{64}")
FORUM = re.compile("forum_p_([0-9a-f]{192})_[0-9a-f]{32}")
SIGNATURE = re.compile(r'SociACL\.forum\.v1\.ES384\.([A-Za-z0-9_-]{128})\.("[A-Za-z0-9_.-]{1,8192}")')


def _deny(status=403):
    raise HTTPException(status, "Squad agent access refused", headers=PRIVATE)


def _require(condition, status=403):
    if not condition:
        _deny(status)


def _uuid(name):
    value = os.environ[name]
    parsed = UUID(value)
    _require(parsed.int and str(parsed) == value, 503)
    return value


@dataclass(frozen=True)
class Settings:
    tenant: str
    source: str
    scope: str
    audience: str
    origin: str
    service: str = field(repr=False)
    secret: bytes = field(repr=False)

    @property
    def namespace(self):
        values = [ISSUER, self.audience, self.tenant, self.source, self.scope, self.origin]
        return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()


def settings():
    try:
        url = httpx.URL(os.environ["S3RCH_AGENT_EDGE_ORIGIN"])
        secret = os.environ["S3RCH_AGENT_SIGNING_SECRET"]
        service = os.environ["S3RCH_SERVICE_CREDENTIAL"]
        scope = os.environ["S3RCH_AGENT_FORUM_SCOPE"]
        audience = os.environ["S3RCH_AGENT_AUDIENCE"]
        _require(url.scheme == "https" and url.host and url.path == "/"
                 and not url.userinfo and not url.query and not url.fragment
                 and HEX.fullmatch(secret) and len(set(secret)) >= 8
                 and secret not in (secret + secret)[1:-1]
                 and secret != service and secret != os.getenv("API_KEY_EXCHANGE_JWT_SECRET")
                 and re.fullmatch(r"[!-~]{1,4096}", service)
                 and re.fullmatch("[A-Za-z0-9_-]{1,128}", scope) and audience in ORIGINS, 503)
        return Settings(_uuid("S3RCH_SPANOPTICON_TENANT_ID"), _uuid("S3RCH_AGENT_SOURCE_ID"),
                        scope, audience, str(url).rstrip("/"), service, bytes.fromhex(secret))
    except (KeyError, ValueError, httpx.InvalidURL):
        _deny(503)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate field")
    return result


def _scopes(values):
    _require(type(values) is list and 1 <= len(values) <= len(ALLOWED)
             and all(type(item) is str and item in ALLOWED for item in values)
             and values == sorted(set(values)))
    return values


def _now():
    return int(time.time())


def _coordinates(key):
    _require(type(key) is str and KEY.fullmatch(key))
    return b"".join(base64.urlsafe_b64decode(part) for part in key.split("."))


def _public(key):
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), b"\x04" + _coordinates(key))
    except ValueError:
        _deny()


def verify_signature(token, signature, agent):
    match = SIGNATURE.fullmatch(signature)
    _require(match and match[2] == json.dumps(token))
    # SociACL signForumRecord signs length-prefixed UTF-8 fields, including
    # the JSON string quotes and the agent's own public key.
    fields = ("sociacl-forum-signature-v1/ES384", agent, match[2])
    parts = [value.encode() for value in fields]
    message = b"".join(len(part).to_bytes(4, "little") + part for part in parts)
    raw = base64.urlsafe_b64decode(match[1])
    key = _public(agent)
    r, s = int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")
    _require(0 < s <= key.curve.group_order // 2)
    try:
        key.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError):
        _deny()


def _headers(config):
    return {"X-Api-Key": config.service, "X-Tenant-ID": config.tenant,
            "Accept-Encoding": "identity", "Cache-Control": "no-store"}


async def authority(client, config, forum, delegation_id, scopes):
    url = config.origin + "/api/v1/acl/sociacl/agent-authority/read"
    async with client.stream("POST", url, headers=_headers(config),
                             json={"forum": forum, "delegationId": delegation_id}) as reply:
        if reply.status_code == 403:
            _deny()
        _require(reply.status_code == 200 and reply.headers.get("content-encoding", "identity") == "identity", 503)
        data = bytearray()
        async for chunk in reply.aiter_bytes():
            _require(len(data) + len(chunk) <= 4096, 503)
            data.extend(chunk)
    grant = json.loads(data.decode(), object_pairs_hook=_unique)
    now = _now()
    expected = dict(version=1, tenant=config.tenant, source=config.source, scope=config.scope,
                    audience=config.audience, forum=forum, delegationId=delegation_id)
    _require(type(grant) is dict and set(grant) == expected.keys() | {
        "agent", "principal", "scopes", "expiresAt", "evaluatedAt"}, 503)
    _require(all(type(grant[k]) is type(v) and grant[k] == v for k, v in expected.items()))
    _require(type(grant["evaluatedAt"]) is int and now - 1 <= grant["evaluatedAt"] <= now
             and type(grant["expiresAt"]) is int and now < grant["expiresAt"] <= now + 86400
             and type(grant["scopes"]) is list and all(s in grant["scopes"] for s in scopes)
             and grant["agent"] != grant["principal"]
             and _coordinates(grant["principal"]).hex() == FORUM.fullmatch(forum)[1])
    _public(grant["agent"])
    return grant


async def consume(client, config, claims):
    url = config.origin + "/api/v1/storage/replays/" + config.namespace + "/" + claims["jti"]
    headers = {**_headers(config), "X-Replay-Expires-At": str(claims["exp"]), "Content-Length": "0"}
    async with client.stream("POST", url, headers=headers, content=b"") as response:
        if response.status_code == 409:
            _deny()
        _require(response.status_code == 204, 503)


def mint(config, grant, scopes, kind):
    now = _now()
    expiry = min(grant["expiresAt"], now + (60 if kind == CHALLENGE else 300))
    _require(now < expiry)
    payload = dict(iss=ISSUER, aud=config.audience, sub=grant["agent"], principal=grant["principal"],
                   tenant=config.tenant, forum=grant["forum"], delegationId=grant["delegationId"],
                   scopes=scopes, purpose=kind, domain=config.namespace,
                   iat=now, exp=expiry, jti=secrets.token_hex(32))
    return jwt.encode(payload, config.secret, algorithm="HS256", headers={"typ": kind})


def proof(config, token, forum):
    _require(type(token) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,8192}", token))
    try:
        decoded = jwt.decode_complete(token, config.secret, algorithms=["HS256"], issuer=ISSUER,
                                      audience=config.audience, options={"strict_aud": True,
                                      "require": ["exp", "iat", "jti", "sub", "principal", "scopes",
                                                  "domain", "purpose", "delegationId", "tenant", "forum"]})
        claims = decoded["payload"]
        _require(decoded["header"]["typ"] == claims["purpose"] == CHALLENGE
                 and claims["domain"] == config.namespace and claims["tenant"] == config.tenant
                 and claims["forum"] == forum and HEX.fullmatch(claims["delegationId"])
                 and HEX.fullmatch(claims["jti"]) and type(claims["iat"]) is int
                 and type(claims["exp"]) is int and claims["iat"] <= _now() < claims["exp"] <= claims["iat"] + 60)
        _scopes(claims["scopes"])
        return claims
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        _deny()


async def _run(body, exchange, config):
    forum = body["forum"]
    _require(type(forum) is str and FORUM.fullmatch(forum), 400)
    async with httpx.AsyncClient(timeout=3, trust_env=False, follow_redirects=False) as client:
        if not exchange:
            delegation = body["delegationId"]
            _require(type(delegation) is str and HEX.fullmatch(delegation), 400)
            scopes = _scopes(body["scopes"])
            grant = await authority(client, config, forum, delegation, scopes)
            return {"challenge": mint(config, grant, scopes, CHALLENGE)}
        claims = proof(config, body["challenge"], forum)
        _require(type(body["signature"]) is str, 400)
        verify_signature(body["challenge"], body["signature"], claims["sub"])
        _require(_now() < claims["exp"])
        await consume(client, config, claims)
        _require(_now() < claims["exp"])
        grant = await authority(client, config, forum, claims["delegationId"], claims["scopes"])
        _require(grant["agent"] == claims["sub"] and grant["principal"] == claims["principal"]
                 and claims["exp"] <= grant["expiresAt"] and _now() < claims["exp"])
        token = mint(config, grant, claims["scopes"], SESSION)
        await outbox.publish_auth_event(
            token=token, tenant_id=UUID(config.tenant), event_type=AUTH_TOKEN_ISSUED_V1,
            payload={"subject": grant["agent"], "grant_type": "squad_agent", "client_id": config.audience},
        )
        return {"tokenType": "Bearer", "token": token}


async def _operation(request, exchange):
    _require(not request.query_params and not any(k in request.headers for k in
             ("origin", "cookie", "authorization", "x-api-key", "x-tenant-id")))
    _require(request.headers.get("content-type", "").split(";")[0].strip().lower() == "application/json"
             and request.headers.get("content-encoding", "identity") == "identity", 415)
    try:
        # Edge rate-limits both native POSTs. Slow uploads must not claim
        # any of the slots reserved for authority and replay operations.
        async with asyncio.timeout(2):
            raw = bytearray()
            async for chunk in request.stream():
                _require(len(raw) + len(chunk) <= 24576, 413)
                raw.extend(chunk)
            try:
                body = json.loads(raw.decode(), object_pairs_hook=_unique)
            except (ValueError, RecursionError):
                _deny(400)
            fields = {"forum", "challenge", "signature"} if exchange else {"forum", "delegationId", "scopes"}
            _require(type(body) is dict and set(body) == fields, 400)
        slots = request.app.state.agent_slots
        _require(not slots.locked(), 429)
        async with slots, asyncio.timeout(5):
            result = await _run(body, exchange, settings())
            return JSONResponse(result, headers=PRIVATE)
    except (TimeoutError, httpx.HTTPError, ValueError, TypeError, RecursionError):
        _deny(503)


@router.post("/challenge")
async def challenge(request: Request):
    return await _operation(request, False)


@router.post("/exchange")
async def exchange(request: Request):
    return await _operation(request, True)
