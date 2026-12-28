"""Mint only owner-authorized, generation-bound organization sessions."""
import asyncio
import os
import uuid
from urllib.parse import urlsplit

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool
from auth_service.deps import CurrentAuthUser, get_access_token_claims
from auth_service import startup_identity
from auth_service._startup_contract import fingerprint
from api.infrastructure.security.tenant_session_jwt import is_smoke_session
from auth_service import session_store

router=APIRouter()


class ScopeUnavailable(RuntimeError):pass


class ScopedRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    tenant_id: uuid.UUID
    organization_id: uuid.UUID
    identity_transfer: StrictBool = False


class ScopeGrant(BaseModel):
    model_config=ConfigDict(extra='forbid')
    subject: str
    user_id: uuid.UUID
    network_id: str=Field(min_length=1,max_length=256)
    tenant_id: uuid.UUID
    organization_id: uuid.UUID
    role: str=Field(pattern='^(admin|member)$')
    can_purchase: StrictBool
    generation: str=Field(min_length=1,max_length=256)
    manifest_sha256: str=Field(pattern='^[a-f0-9]{64}$')


def owner_configuration():
    url=os.environ.get('AUTH_SCOPE_AUTHORITY_URL','').rstrip('/')
    token=os.environ.get('AUTH_SCOPE_AUTHORITY_TOKEN','')
    generation=os.environ.get('AUTH_SCOPE_GENERATION','')
    manifest=os.environ.get('AUTH_SCOPE_MANIFEST_SHA256','')
    if startup_identity.enabled() and not generation and not manifest:
        config = startup_identity.configuration()
        generation, manifest = 'startup-v1', fingerprint(config)
    if not all((url,token,generation,manifest)):raise ScopeUnavailable('Scope owner configuration required')
    try:
        parsed=urlsplit(url)
        if parsed.scheme!='https' or not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
            raise ValueError('Verified TLS owner endpoint required')
    except ValueError as exc:
        raise ScopeUnavailable('Verified TLS owner endpoint required') from exc
    return url,token,generation,manifest


async def _test_owner_scope(config, subject, tenant_id, organization_id):
    control = str(tenant_id) == startup_identity.CONTROL
    if control:
        if subject != startup_identity.CONTROL_PERSON or str(organization_id) != startup_identity.CONTROL_ORG:
            return None
    elif (str(tenant_id) != config['owner']['tenant_id']
            or not any(org['organization_id'] == str(organization_id)
                       and org['tenant_id'] == str(tenant_id)
                       for org in config['binding']['organizations'].values())):
        return None
    async def read_scope():
        return await startup_identity.owner(
            'scope', config, subject=subject, tenant_id=str(tenant_id),
            organization_id=str(organization_id),
        )

    # Only the owner lookup is read-only. Session issuance stays single-shot.
    async with asyncio.timeout(10):
        try:
            body = await read_scope()
        except httpx.HTTPStatusError as error:
            if error.response.status_code != 503:
                raise
            await asyncio.sleep(0.25)
            body = await read_scope()
    if body is None:
        return None
    grant = ScopeGrant.model_validate(body)
    if (grant.subject != subject or str(grant.user_id) != subject
            or grant.tenant_id != tenant_id or grant.organization_id != organization_id
            or grant.network_id != config['owner']['network_id']
            or (control and (grant.role != 'member' or grant.can_purchase))
            or grant.generation != (startup_identity.CONTROL_GENERATION if control else 'startup-v1')
            or grant.manifest_sha256 != fingerprint(config)):
        raise ValueError('TEST scope binding differs')
    return grant


async def current_scope(subject, tenant_id, organization_id):
    try:
        if startup_identity.test_owner_enabled() and str(tenant_id) == startup_identity.CONTROL:
            return await _test_owner_scope(startup_identity.configuration(), subject, tenant_id, organization_id)
        if startup_identity.test_owner_tenant(tenant_id):
            config = startup_identity.configuration()
            if subject != config['binding']['oidc']['broker_subject']:
                return None
            return await _test_owner_scope(config, subject, tenant_id, organization_id)
        url, token, generation, manifest = owner_configuration()
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            response = await client.post(
                url + '/api/v1/internal/organization-authority/check',
                headers={'Authorization': 'Bearer ' + token},
                json={'subject': subject, 'tenant_id': str(tenant_id),
                      'organization_id': str(organization_id), 'capability': 'member'},
            )
            response.raise_for_status()
            body = response.json()
        if (startup_identity.enabled() and isinstance(body, dict)
                and body.get('generation') == 'startup-v1'):
            generation, manifest = 'startup-v1', fingerprint(startup_identity.configuration())
        if body is None:
            return None
        grant = ScopeGrant.model_validate(body)
        if (grant.subject != subject or grant.tenant_id != tenant_id or grant.organization_id != organization_id
                or grant.generation != generation or grant.manifest_sha256 != manifest):
            raise ValueError('Scope binding differs')
        return grant
    except (httpx.HTTPError, OSError, ValueError) as exc:
        raise ScopeUnavailable('Current scope authority unavailable') from exc


@router.post('/scoped-session')
async def scoped_session(body: ScopedRequest,request: Request,user: CurrentAuthUser,claims: dict=Depends(get_access_token_claims)):
    headers={'Cache-Control':'no-store','Pragma':'no-cache'}
    if is_smoke_session(claims) or claims.get('spanopticon_auth'):
        raise HTTPException(403,'Fresh issuer identity required',headers=headers)
    client_id=claims.get('azp') or claims.get('client_id')
    if (not isinstance(client_id,str) or not client_id.strip()
            or (claims.get('azp') and claims.get('client_id') and claims['azp']!=claims['client_id'])):
        raise HTTPException(403,'Unambiguous verified issuer client required',headers=headers)
    selected=request.headers.get('X-Tenant-ID')
    if selected and selected!=str(body.tenant_id):raise HTTPException(403,'Tenant selection differs',headers=headers)
    try:grant=await current_scope(user.sub,body.tenant_id,body.organization_id)
    except ScopeUnavailable as exc:raise HTTPException(503,'Scope authority unavailable',headers=headers) from exc
    if grant is None:raise HTTPException(403,'Current organization membership required',headers=headers)
    try:
        if grant.generation == startup_identity.CONTROL_GENERATION and body.identity_transfer:
            raise ValueError('Control cannot transfer identity')
        startup_identity.verify_test_scope(claims, grant)
    except (ValueError, OSError):
        raise HTTPException(403, 'Startup scope refused', headers=headers) from None
    from auth_service import transfer_permission
    try:
        transfer = transfer_permission.select(claims, grant) if body.identity_transfer else None
    except (ValueError, OSError):
        raise HTTPException(403, 'Transfer permission unavailable', headers=headers) from None
    access, expires_in = session_store.issue(
        "organization",
        claims={**transfer_permission.without_transfer(claims), "azp": client_id,
                "permissions": [], "realm_access": {"roles": []}, "groups": []},
        tenant_id=body.tenant_id,
        extra_roles=["org:" + grant.role],
        scope_claims={"scope_version": 1, "scope_kind": "organization",
                      "organization_id": str(grant.organization_id), "network_id": grant.network_id,
                      "scope_generation": grant.generation, "scope_manifest_sha256": grant.manifest_sha256},
        transfer_grant=transfer,
    )
    from auth_service import outbox
    from controlplane_api.event_types import AUTH_TOKEN_ISSUED_V1
    await outbox.publish_auth_event(token=access,tenant_id=body.tenant_id,event_type=AUTH_TOKEN_ISSUED_V1,
        payload={'subject':user.sub,'grant_type':'organization_scope','client_id':client_id,
                 'organization_id':str(grant.organization_id),'network_id':grant.network_id,
                 'scope_generation':grant.generation,'scope_manifest_sha256':grant.manifest_sha256})
    from fastapi.responses import JSONResponse
    return JSONResponse({'access_token':access,'expires_in':expires_in,'token_type':'Bearer'},headers=headers)
