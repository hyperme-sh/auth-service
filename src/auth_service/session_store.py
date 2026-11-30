"""Issue and verify purpose-bound Auth sessions through one interface.

Auth records issued tokens by digest in its existing PostgreSQL outbox transaction.
Peer services verify the signed credential without querying that database.
"""

from collections.abc import Collection
from typing import Literal
from uuid import UUID

import jwt
from controlplane_api.config import settings
from api.infrastructure.security.tenant_session_jwt import (
    ALG,
    ISSUER,
    TTL_SECONDS,
    mint_host_setup_session,
    mint_tenant_session_jwt,
    try_decode_host_setup_session,
    try_decode_tenant_session_jwt,
)

SessionPurpose = Literal["renter", "organization", "network", "host_setup"]
BROWSER_PURPOSES = ("renter", "organization", "network")


def issue(
    purpose: SessionPurpose,
    *,
    claims: dict,
    tenant_id: UUID,
    extra_roles: list[str] | None = None,
    extra_permissions: list[str] | None = None,
    scope_claims: dict | None = None,
    transfer_grant: dict | None = None,
) -> tuple[str, int]:
    if purpose == "host_setup":
        # Plane uses the setup-specific issuer and audience to keep this
        # credential out of ordinary browser/API authorization.
        return mint_host_setup_session(claims=claims, tenant_id=tenant_id), TTL_SECONDS
    if purpose not in BROWSER_PURPOSES:
        raise ValueError("Unknown session purpose")

    base = mint_tenant_session_jwt(
        claims=claims, tenant_id=tenant_id, extra_roles=extra_roles,
        extra_permissions=extra_permissions,
    )
    secret = settings.usable_api_key_exchange_secret()
    payload = jwt.decode(base, secret, algorithms=[ALG], issuer=ISSUER)
    if scope_claims is not None:
        payload.update(scope_claims)
    payload["purpose"] = purpose
    if transfer_grant is not None:
        from auth_service.transfer_permission import attach
        attach(payload, transfer_grant)
    return jwt.encode(payload, secret, algorithm=ALG), payload["exp"] - payload["iat"]


def verify(token: str, *, purposes: Collection[SessionPurpose]) -> dict | None:
    """Return claims only for the verified issuer and an allowed purpose."""
    if "host_setup" in purposes:
        setup = try_decode_host_setup_session(token)
        if setup is not None:
            return setup
    if not any(purpose in BROWSER_PURPOSES for purpose in purposes):
        return None
    claims = try_decode_tenant_session_jwt(token)
    if claims is None:
        return None
    purpose = claims.get("purpose")
    if purpose not in BROWSER_PURPOSES or purpose not in purposes:
        return None
    if purpose == "renter":
        if "scope_version" in claims or "scope_kind" in claims:
            return None
    elif claims.get("scope_version") != 1 or claims.get("scope_kind") != purpose:
        return None
    return claims
