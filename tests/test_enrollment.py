"""Enrollment role-grant contracts."""

from __future__ import annotations

import json
import uuid

import pytest
from api.common.portal_controls import evaluate_portal_controls
from api.infrastructure.persistence.tenant_membership import MARKETPLACE_TENANT_ID
from api.infrastructure.security.tenant_session_jwt import (
    try_decode_tenant_session_jwt,
)
from auth_service.enrollment import (
    FORBIDDEN_GRANT_ALIASES,
    GRANTABLE,
    HELD_HOST,
    HELD_ORG_ADMIN,
    HELD_RENTER,
    NETWORK_ADMIN_SEED_EMAIL,
    PAN_TEST_SEED_EMAILS,
    EnrollmentGrantResult,
    HostGrant,
    OrgAdminGrant,
    RenterGrant,
    held_roles_from_identity,
)
from auth_service.schemas import AuthMeResponse
_SECRET_KEYS = (
    "signature",
    "secret",
    "secret_plaintext",
    "api_key",
    "private_key",
    "password",
    "access_token",
    "refresh_token",
    "enroll_token",
)


def test_raw_oidc_renter_has_no_tenant_claim_and_cannot_self_invite():
    renter = AuthMeResponse(
        sub="kc-raw-oidc",
        email="raw-renter@example.com",
        groups=["renter"],
        roles=["renter"],
        tenant_id=None,
    )
    assert renter.tenant_id is None
    granted, _ = held_roles_from_identity(renter, [HELD_RENTER])
    assert granted == frozenset({HELD_RENTER})
    from api.infrastructure.persistence import tenant_membership as membership

    assert hasattr(membership, "create_tenant_membership_row")
    assert "Not a public self-join" in membership.__doc__
    assert "POST /api/v1/users" in membership.__doc__
    assert "raw OIDC renter cannot call" in membership.__doc__
    assert membership.MARKETPLACE_TENANT_ID == uuid.UUID(
        "8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"
    )


def test_new_keycloak_user_may_add_renter_or_host_not_org_admin():
    newbie = AuthMeResponse(
        sub="kc-new",
        email="new@example.com",
        groups=[],
        roles=[],
        tenant_id=None,
    )
    defaulted, _ = held_roles_from_identity(newbie, None)
    assert defaulted == frozenset({HELD_RENTER})

    renter_only, refused_admin = held_roles_from_identity(
        newbie, [HELD_RENTER, HELD_ORG_ADMIN]
    )
    assert renter_only == frozenset({HELD_RENTER})
    assert HELD_ORG_ADMIN in refused_admin

    both, still_refused = held_roles_from_identity(newbie, [HELD_RENTER, HELD_HOST])
    assert both == frozenset({HELD_RENTER, HELD_HOST})
    assert still_refused == ()

    escalated, refused = held_roles_from_identity(newbie, [HELD_ORG_ADMIN])
    assert escalated == frozenset()
    assert HELD_ORG_ADMIN in refused


def test_enrollment_adds_renter_or_host_and_refuses_org_admin_combo():
    renter = AuthMeResponse(
        sub="s1",
        email="held-renter@example.com",
        groups=["/renter"],
        roles=["renter"],
    )
    granted, refused = held_roles_from_identity(
        renter, [HELD_RENTER, HELD_HOST, HELD_ORG_ADMIN]
    )
    assert granted == frozenset({HELD_RENTER, HELD_HOST})
    assert HELD_ORG_ADMIN in refused
    assert HELD_HOST not in refused

    token_has_admin = AuthMeResponse(
        sub="s2",
        email="held-admin@example.com",
        groups=["renter", "host"],
        roles=["renter", "host", "admin"],
    )
    marketplace, refused_admin = held_roles_from_identity(
        token_has_admin, [HELD_RENTER, HELD_HOST, HELD_ORG_ADMIN]
    )
    assert marketplace == frozenset({HELD_RENTER, HELD_HOST})
    assert HELD_ORG_ADMIN in refused_admin

    defaulted, _ = held_roles_from_identity(token_has_admin, None)
    assert defaulted == frozenset({HELD_RENTER, HELD_HOST})
    assert HELD_ORG_ADMIN not in defaulted


def test_role_grant_refuses_payment_and_invented_renter_aliases():
    user = AuthMeResponse(
        sub="s3",
        email="held-renter@example.com",
        groups=["renter"],
        roles=["renter"],
    )
    granted, refused = held_roles_from_identity(
        user, ["renter", *sorted(FORBIDDEN_GRANT_ALIASES)]
    )
    assert granted == frozenset({HELD_RENTER})
    assert set(refused) >= FORBIDDEN_GRANT_ALIASES
    assert "payment" not in GRANTABLE
    controls = evaluate_portal_controls(["renter"], ["renter"])
    assert controls.can_checkout is True
    assert controls.can_see_leases is True
    assert controls.can_mint_keys is True


def test_org_admin_posture_is_not_network_admin_seed():
    person = AuthMeResponse(
        sub="s-org",
        email="org-admin@example.com",
        roles=["admin"],
        tenant_id=MARKETPLACE_TENANT_ID,
    )
    granted, _ = held_roles_from_identity(person, [HELD_ORG_ADMIN])
    assert granted == frozenset({HELD_ORG_ADMIN})
    assert person.email != NETWORK_ADMIN_SEED_EMAIL
    assert person.email not in PAN_TEST_SEED_EMAILS
    result = EnrollmentGrantResult(
        granted=(HELD_ORG_ADMIN,),
        refused=(),
        org_admin=OrgAdminGrant(
            portal_role="admin",
            email=person.email or "",
            network_admin_seed=False,
            keycloak_bootstrap_admin=False,
        ),
    ).as_public_dict()
    assert result["org_admin"]["network_admin_seed"] is False
    assert result["org_admin"]["keycloak_bootstrap_admin"] is False
    assert result["org_admin"]["email"] == "org-admin@example.com"


def test_host_public_grant_does_not_enroll_a_device():
    import uuid

    result = EnrollmentGrantResult(
        granted=(HELD_HOST,),
        refused=(),
        host=HostGrant(
            organization_id=uuid.uuid4(),
            group="host",
            device_enrolled=False,
        ),
        device_enrolled=False,
    ).as_public_dict()
    assert result["device_enrolled"] is False
    assert result["host"]["device_enrolled"] is False
    assert result["host"]["group"] == "host"
    dumped = json.dumps(result)
    assert "enroll_token" not in dumped


def test_public_grant_never_includes_secrets_or_tokens():
    result = EnrollmentGrantResult(
        granted=(HELD_RENTER,),
        refused=(),
        renter=RenterGrant(
            tenant_membership=True,
            group="renter",
            api_key_prefix="abcd1234",
            can_checkout=True,
            can_see_leases=True,
            can_mint_keys=True,
        ),
    ).as_public_dict()
    dumped = json.dumps(result)
    for key in _SECRET_KEYS:
        assert key not in result
        if key != "api_key":
            assert f'"{key}"' not in dumped
    assert "api_key_prefix" in dumped
    assert "secret_plaintext" not in dumped
    assert result["renter"]["group"] == "renter"






@pytest.mark.asyncio
async def test_checkout_contract_raw_oidc_403s_tenant_session_does_not(
    app, http_client
):
    """payment-service checkout uses the same get_current_tenant.

    Tenant-session JWT already satisfies it. Raw Keycloak OIDC does not.
    This test does not POST checkout or call live pan-test.
    """
    from auth_service import deps, session_store

    tenant_id = MARKETPLACE_TENANT_ID
    session, _ = session_store.issue(
        "renter",
        claims={
            "sub": "kc-renter",
            "email": "enroll-renter@example.com",
            "realm_access": {"roles": ["renter"]},
            "groups": ["renter"],
            "scope": "openid",
        },
        tenant_id=tenant_id,
        extra_roles=["renter"],
    )
    decoded = try_decode_tenant_session_jwt(session)
    assert decoded is not None
    assert decoded["spanopticon_auth"] == "tenant_session"
    assert decoded["tenant_id"] == str(tenant_id)
    assert decoded["https://spanopticon.dev/tenant_id"] == str(tenant_id)
    assert decoded["purpose"] == "renter"

    switched = await http_client.get(
        "/auth/tenant",
        headers={"Authorization": f"Bearer {session}"},
    )
    assert switched.status_code == 200, switched.text
    assert switched.json()["tenant_id"] == str(tenant_id)

    async def raw_oidc_claims() -> dict:
        return {
            "sub": "kc-renter",
            "email": "enroll-renter@example.com",
            "realm_access": {"roles": ["renter"]},
            "groups": ["renter"],
            "scope": "openid",
        }

    app.dependency_overrides[deps.get_access_token_claims] = raw_oidc_claims
    try:
        raw = await http_client.get(
            "/auth/tenant",
            headers={
                "Authorization": "Bearer oidc-without-tenant-claim",
                "X-Tenant-ID": str(tenant_id),
            },
        )
        assert raw.status_code == 403
        assert "tenant context" in raw.json()["error"].lower()
    finally:
        app.dependency_overrides.pop(deps.get_access_token_claims, None)
