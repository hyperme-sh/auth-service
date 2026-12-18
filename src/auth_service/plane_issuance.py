"""Submit one token decision and its complete batch of derivative events."""
import hashlib
import os
import ssl
from uuid import NAMESPACE_URL, UUID, uuid5

import httpx


class PlaneUnavailable(Exception):
    """Never return an issued token without a matching Plane acknowledgement."""


def endpoint():
    value = (os.getenv("HYPERMESH_PLANE_URL") or os.getenv("PLANE_SERVICE_URL") or "").strip()
    credential = os.getenv("PLANE_AUTH_ISSUANCE_TOKEN", "").strip()
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL:
        raise PlaneUnavailable from None
    if (not credential or not url.host or url.userinfo or url.query or url.fragment
            or url.path != "/" or url.scheme != "https"):
        raise PlaneUnavailable
    return url.join("/api/v1/hypermesh/internal/auth/issuances"), credential


def plane_client():
    ca = os.getenv("PLANE_CA_PEM")
    context = ssl.create_default_context(cadata=ca) if ca else True
    return httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False, verify=context)


class Issuance:
    def __init__(self):
        self.body = None
        self.operation = None
        self.ids = []

    def add(self, *, token, tenant_id, event_type, payload):
        if not isinstance(token, str) or not token:
            raise ValueError("Issued token is required")
        tenant = UUID(str(tenant_id)) if tenant_id is not None else UUID(int=0)
        if tenant_id is not None and not tenant.int:
            raise ValueError("Reserved tenant")
        digest = hashlib.sha256(token.encode()).hexdigest()
        operation = uuid5(NAMESPACE_URL, f"auth-service:{tenant}:{digest}")
        if self.operation is None:
            self.operation = operation
            self.body = {
                "tenant_id": str(tenant) if tenant.int else None,
                "token_sha256": digest,
                "events": [],
            }
        if self.operation != operation:
            raise ValueError("Mixed issuance batch")
        if not tenant.int:
            return None
        identifier = uuid5(operation, event_type)
        if identifier in self.ids:
            raise ValueError("Duplicate issuance event")
        self.ids.append(identifier)
        self.body["events"].append({"event_type": event_type, "payload": payload})
        return identifier

    async def commit(self):
        if self.body is None:
            return
        url, credential = endpoint()
        try:
            async with plane_client() as client:
                response = await client.post(
                    url, json=self.body, headers={"Authorization": "Bearer " + credential},
                )
            expected = {"issuance_id": str(self.operation), "event_ids": list(map(str, self.ids))}
            if response.status_code != 200 or response.json() != expected:
                raise PlaneUnavailable
        except (httpx.HTTPError, ValueError):
            raise PlaneUnavailable from None
