"""Commit one Plane issuance before releasing a successful response."""
import os
import uuid

import httpx

from auth_service.health import PROBE_PATHS

from api.interfaces.middlewares.database_middleware import get_tenant_host
from controlplane_api.utils import get_logger, is_tenancy_enabled
from auth_service.outbox import pending
from auth_service.plane_issuance import Issuance, PlaneUnavailable
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

logger = get_logger(__name__)
HEALTH_PATHS = {"/api/v1/health", "/api/v1/health/"}
EXPLICIT_TENANT_PATHS = {"/auth/scoped-session", "/auth/network-session", "/auth/enrollment/marketplace"}
EXPLICIT_TENANT_PATHS.update({"/auth/squad-agent/challenge", "/auth/squad-agent/exchange"})


class TenantOwnerUnavailable(Exception):
    """The configured tenant owner could not resolve the request."""


async def resolve_owner_tenant(host, url, token):
    if not url or not token:
        raise TenantOwnerUnavailable
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            response = await client.get(
                url.rstrip("/") + "/api/v1/internal/identity/domain",
                params={"host": host},
                headers={"Authorization": "Bearer " + token},
            )
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return uuid.UUID(response.json()["tenant_id"])
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError) as error:
        raise TenantOwnerUnavailable from error


async def resolve_tenant(request):
    if not is_tenancy_enabled():
        return None
    host = None if request.url.path.rstrip("/") in EXPLICIT_TENANT_PATHS else get_tenant_host(request)
    if host:
        owner_url = os.environ.get("USER_SERVICE_URL", "")
        owner_token = os.environ.get("TENANT_OWNER_TOKEN", "")
        if owner_url or owner_token:
            tenant = await resolve_owner_tenant(host, owner_url, owner_token)
            if tenant is not None:
                request.state.frontend_host = host
                return tenant

    tenant = request.headers.get("X-Tenant-ID") or request.query_params.get("tenant_id")
    if tenant:
        try:
            return uuid.UUID(tenant)
        except ValueError:
            logger.warning("Invalid tenant id header/param: %r", tenant)
    return None


class AuthTransactionMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.url.path in PROBE_PATHS and request.method == "GET":
            return await call_next(request)
        batch = Issuance()
        token = pending.set(batch)
        try:
            request.state.tenant_id = await resolve_tenant(request)
            response = await call_next(request)
            if response.status_code < 400:
                await batch.commit()
            return response
        except TenantOwnerUnavailable:
            return JSONResponse({"detail": "Tenant owner unavailable"}, status_code=503)
        except PlaneUnavailable:
            return JSONResponse({"detail": "Issuance unavailable"}, status_code=503,
                                headers={"Cache-Control": "no-store"})
        finally:
            pending.reset(token)
