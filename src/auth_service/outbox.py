"""Stage events until the request has succeeded."""
from contextvars import ContextVar

from auth_service.plane_issuance import Issuance

pending: ContextVar[Issuance] = ContextVar("pending_auth_issuance")


async def publish_auth_event(*, token, tenant_id, event_type, payload):
    return pending.get().add(
        token=token, tenant_id=tenant_id, event_type=event_type, payload=payload,
    )
