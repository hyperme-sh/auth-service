"""Service-local probes for Auth deployments."""

import asyncio

from fastapi import APIRouter, Request, Response
import httpx
from auth_service.plane_issuance import PlaneUnavailable, endpoint, plane_client

LIVENESS_PATH = "/api/v1/health/live"
READINESS_PATH = "/api/v1/health/ready"
PROBE_PATHS = {LIVENESS_PATH, READINESS_PATH}

router = APIRouter(include_in_schema=False)


@router.get(LIVENESS_PATH)
async def live() -> Response:
    return Response(status_code=200)


async def _plane_ready(url: httpx.URL, credential: str) -> bool:
    async with plane_client() as client:
        async with client.stream(
            "GET", str(url) + "/ready", headers={"Authorization": "Bearer " + credential},
        ) as response:
            return response.status_code == 204


@router.get(READINESS_PATH)
async def ready(request: Request) -> Response:
    try:
        url, credential = endpoint()
        async with asyncio.timeout(2):
            available = await _plane_ready(url, credential)
    except (PlaneUnavailable, httpx.HTTPError, TimeoutError, OSError, ValueError):
        return Response(status_code=503)
    return Response(status_code=200 if available else 503)
