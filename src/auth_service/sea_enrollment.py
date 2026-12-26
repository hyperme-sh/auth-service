"""Verify s3rch-web authentication and browser possession independently."""
import asyncio
import base64
import binascii
from functools import lru_cache
import hashlib
import json
import os
import time
from uuid import UUID

import httpx
import jwt
from controlplane_api.config import settings
from controlplane_identity.account_lifecycle import require_open_account
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from auth_service.sea_history import History, attest
from auth_service.claims import mfa_satisfied
from auth_service.keycloak_oidc import introspect_access_token
from auth_service.plane_issuance import plane_client

router = APIRouter(prefix="/auth/sea")
CLIENT = "s3rch-web"
AUDIENCE = "s3rch-sea-enrollment"


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Completion(Start):
    history: History | None = None
    principal: str = Field(pattern=r"^[A-Za-z0-9_-]{64}[.][A-Za-z0-9_-]{64}$")
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{128}$")
    challenge: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


@lru_cache(maxsize=2)
def jwks(issuer):
    return jwt.PyJWKClient(issuer + "/protocol/openid-connect/certs", timeout=5)


async def identity(request: Request):
    issuer = os.getenv("KEYCLOAK_ISSUER", "")
    tenant = os.getenv("SEA_ENROLLMENT_TENANT_ID", "")
    origin = os.getenv("SEA_BROWSER_ORIGIN", "")
    if not issuer.startswith("https://") or not tenant or not origin.startswith("https://"):
        raise HTTPException(503, "Enrollment disabled")
    origins = {origin}
    if issuer == "https://auth.hyperme.sh/realms/controlplane":
        if origin != "https://s3r.ch":
            raise HTTPException(503, "Enrollment disabled")
        origins.add("https://www.s3r.ch")
    supplied = request.headers.getlist("origin")
    if len(supplied) != 1 or supplied[0] not in origins:
        raise HTTPException(403, "Invalid site")
    values = request.headers.getlist("authorization")
    if len(values) != 1 or not values[0].startswith("Bearer ") or len(values[0]) > 16384:
        raise HTTPException(401, "Sign in required")
    token = values[0][7:]
    try:
        key = await asyncio.to_thread(jwks(issuer).get_signing_key_from_jwt, token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], issuer=issuer, audience=AUDIENCE,
                            options={"require": ["iss", "sub", "iat", "exp", "aud", "azp"]})
        if (claims["azp"] != CLIENT or claims.get("typ") != "Bearer" or not claims["sub"]
                or "purpose" in claims or "spanopticon_auth" in claims or not mfa_satisfied(claims)):
            raise jwt.InvalidTokenError()
        if settings.auth_token_validation_mode == "introspection":
            status = await introspect_access_token(token)
            if status.get("active") is not True:
                raise jwt.InvalidTokenError()
        await asyncio.to_thread(require_open_account, claims)
    except (jwt.PyJWTError, ValueError, TypeError):
        raise HTTPException(401, "Invalid login") from None
    try:
        tenant = str(UUID(tenant))
    except ValueError:
        raise HTTPException(503, "Enrollment disabled") from None
    scope = json.dumps(["s3rch-sea-v1", tenant, issuer, CLIENT, claims["sub"]], separators=(",", ":"))
    user = {"tenant": tenant, "account": hashlib.sha256(scope.encode()).hexdigest()}
    if os.getenv("SEA_HISTORY_SIGNER_DER"):
        user["credential"] = dict(tenant=tenant, iss=issuer, sub=claims["sub"])
    return user


def verify(account, proof):
    message = f"s3rch-sea-v1\n{account}\n{proof.challenge}\n{proof.principal}"
    try:
        x, y = (int.from_bytes(base64.urlsafe_b64decode(v), "big") for v in proof.principal.split("."))
        key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP384R1()).public_key()
        raw = base64.urlsafe_b64decode(proof.signature)
        signature = utils.encode_dss_signature(int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))
        key.verify(signature, message.encode(), ec.ECDSA(hashes.SHA384()))
    except (InvalidSignature, ValueError, binascii.Error):
        raise HTTPException(403, "Invalid signing proof") from None


async def plane(operation, data):
    credential = os.getenv("PLANE_SEA_ENROLLMENT_TOKEN")
    url = httpx.URL(os.getenv("PLANE_SEA_ENROLLMENT_ORIGIN", ""))
    if (not credential or url.scheme != "https" or not url.host or url.userinfo
            or url.path != "/" or url.query or url.fragment):
        raise HTTPException(503, "Enrollment disabled")
    try:
        async with plane_client() as client:
            result = await client.post(url.join("/api/v1/hypermesh/internal/auth/sea/" + operation),
                                       headers={"Authorization": "Bearer " + credential}, json=data)
        if result.status_code == 409:
            raise HTTPException(409, "Challenge expired or account already enrolled")
        result.raise_for_status()
        return result.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(503, "Enrollment unavailable") from None


@router.post("/challenge")
async def challenge(body: Start, user=Depends(identity)):
    user = user.copy()
    credential = user.pop("credential", None)
    context = {"history": dict(credential, issuedAt=int(time.time()))} if credential else {}
    result = await plane("challenge", user)
    return JSONResponse({**context, "account": user["account"], "challenge": result["challenge"],
                         "principal": result["principal"]}, headers={"Cache-Control": "no-store"})


@router.post("/complete")
async def complete(body: Completion, user=Depends(identity)):
    verify(user["account"], body)
    user = user.copy()
    credential = user.pop("credential", None)
    if body.history is not None:
        if not credential:
            raise HTTPException(403, "History disabled")
        user["history"] = attest(body, credential)
    result = await plane("complete", {**user, "challenge": body.challenge, "principal": body.principal})
    if result.get("principal") != body.principal:
        raise HTTPException(503, "Enrollment not confirmed")
    return JSONResponse({"principal": body.principal, "currentKey": body.principal},
                        headers={"Cache-Control": "no-store"})
