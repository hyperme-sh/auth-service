import jwt
import pytest
from controlplane_api.config import settings

from auth_service import session_store
from auth_service.app import create_app


MISSING = object()


@pytest.mark.parametrize("purpose", ["renter", "organization", "network", "host_setup"])
def test_signed_session_is_only_accepted_for_its_bound_purpose(app, tenant_uuid, purpose):
    claims = {"sub": "new-person", "azp": "controlplane-frontend"}
    kwargs = {}
    if purpose == "host_setup":
        claims["azp"] = "hypermesh-host-setup"
    elif purpose in ("organization", "network"):
        kwargs["scope_claims"] = {"scope_version": 1, "scope_kind": purpose}
    token, expires_in = session_store.issue(purpose, claims=claims, tenant_id=tenant_uuid, **kwargs)

    verified = session_store.verify(token, purposes=(purpose,))
    assert verified is not None
    assert verified["purpose"] == purpose
    assert verified["tenant_id"] == str(tenant_uuid)
    assert expires_in == 900
    for other in ("renter", "organization", "network", "host_setup"):
        if other != purpose:
            assert session_store.verify(token, purposes=(other,)) is None


@pytest.mark.parametrize("replacement", [MISSING, "", "anything", "network", "host_setup"])
def test_genuine_signature_cannot_substitute_a_required_purpose(app, tenant_uuid, replacement):
    token, _ = session_store.issue("renter", claims={"sub": "person"}, tenant_id=tenant_uuid)
    claims = session_store.verify(token, purposes=("renter",))
    assert claims is not None
    if replacement is MISSING:
        claims.pop("purpose")
    else:
        claims["purpose"] = replacement
    changed = jwt.encode(claims, settings.usable_api_key_exchange_secret(), algorithm="HS256")
    assert session_store.verify(changed, purposes=("renter",)) is None
    assert session_store.verify(changed, purposes=session_store.BROWSER_PURPOSES) is None


@pytest.mark.parametrize(
    "purpose, scope",
    [
        ("renter", {"scope_kind": "organization"}),
        ("renter", {"scope_version": 1}),
        ("organization", {}),
        ("organization", {"scope_version": 1, "scope_kind": "network"}),
        ("organization", {"scope_version": 2, "scope_kind": "organization"}),
        ("network", {"scope_kind": "network"}),
        ("network", {"scope_version": 1, "scope_kind": "organization"}),
        ("network", {"scope_version": 1}),
    ],
)
def test_signed_session_rejects_inconsistent_scope(app, tenant_uuid, purpose, scope):
    token, _ = session_store.issue(
        purpose,
        claims={"sub": "person", "azp": "controlplane-frontend"},
        tenant_id=tenant_uuid,
        scope_claims=scope,
    )
    assert session_store.verify(token, purposes=(purpose,)) is None
    assert session_store.verify(token, purposes=session_store.BROWSER_PURPOSES) is None


def test_default_app_serves_only_normal_auth_routes():
    app = create_app()
    paths = {path for path in app.openapi()["paths"] if path.startswith("/auth/")}
    assert paths == {
        "/auth/login", "/auth/callback", "/auth/refresh", "/auth/me", "/auth/tenant",
        "/auth/sea/challenge", "/auth/sea/complete",
        "/auth/squad-agent/challenge", "/auth/squad-agent/exchange",
        "/auth/switch-tenant", "/auth/scoped-session", "/auth/network-session",
        "/auth/enrollment/marketplace", "/auth/enrollment/grant",
        "/auth/host-setup/me", "/auth/host-setup/enrollment/grant", "/auth/host-setup/session",
        "/auth/startup/reconcile", "/auth/startup/identity", "/auth/startup/status",
    }
    assert not any("Nightly" in entry.cls.__name__ for entry in app.user_middleware)
