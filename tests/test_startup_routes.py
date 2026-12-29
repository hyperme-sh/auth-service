"""Startup route contracts preserve the existing verified-claims dependency."""
import json
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import UUID, uuid4
import httpx
import pytest
import respx
from auth_service import deps, operator_binding, routes, startup_identity
from auth_service._startup_contract import fingerprint
from auth_service.tenant_switch import TenantSwitchGrant


@pytest.fixture
def startup_config(tmp_path,monkeypatch):
    config=json.loads(Path(__file__).with_name('fixtures').joinpath('startup-identity.json').read_text())
    path=tmp_path/'mapping.json';path.write_text(json.dumps(config));path.chmod(0o600)
    for key,value in {'STARTUP_IDENTITY_ENABLED':'1','STARTUP_IDENTITY_CONFIG_FILE':str(path),'AUTH_STARTUP_TOKEN':'unit-writer',
        'AUTH_IDENTITY_OWNER_URL':'https://owner.example.invalid','AUTH_IDENTITY_OWNER_TOKEN':'unit-binder','USER_STARTUP_READ_TOKEN':'unit-reader'}.items():
        monkeypatch.setenv(key,value)
    return config


async def test_startup_route_refuses_browser_and_wrong_configuration(app,http_client,startup_config,monkeypatch):
    action=AsyncMock();monkeypatch.setattr(startup_identity,'reconcile',action)
    for token,sha,status in [('browser','0'*64,401),('unit-writer','0'*64,409)]:
        response=await http_client.post('/auth/startup/reconcile',headers={'Authorization':'Bearer '+token},json={'mapping_sha256':sha})
        assert response.status_code==status
    action.assert_not_called()


def owner_person(startup_config):
    c=startup_config
    return {'schema_version':1,'mapping_sha256':fingerprint(c),'status':'reconciled','person_id':'00000000-0000-4000-8000-000000000110',
        'broker_subject':'expected','tenant_id':c['owner']['tenant_id'],'network_id':c['owner']['network_id'],
        'organizations':[{'slug':s,'id':o['organization_id'],'tenant_id':o['tenant_id'],'roles':o['roles']} for s,o in sorted(c['binding']['organizations'].items())]}


@pytest.mark.parametrize("statuses,expected", [
    ([503, 200], 200), ([503, 503], 503), ([409], 409), ([403], 409),
])
@respx.mock
async def test_status_read_recovery(http_client, startup_config, monkeypatch, statuses, expected):
    monkeypatch.setattr(startup_identity, "test_owner_enabled", lambda: True)
    monkeypatch.setattr(startup_identity, "configuration", lambda: startup_config)
    monkeypatch.setenv("AUTH_STARTUP_READ_TOKEN", "unit-reader")
    peer = respx.post("https://owner.example.invalid/api/v1/internal/startup/status").mock(
        side_effect=[httpx.Response(code, json=owner_person(startup_config)) for code in statuses])
    response = await http_client.post("/auth/startup/status",
        headers={"Authorization": "Bearer unit-reader"},
        json={"mapping_sha256": fingerprint(startup_config)})
    assert response.status_code == expected
    assert peer.call_count == len(statuses)


@respx.mock
async def test_bind_outage_never_replays_write(http_client, startup_config):
    base = "https://owner.example.invalid/api/v1/internal/startup/"
    respx.post(base + "status").respond(json=owner_person(startup_config))
    write = respx.post(base + "bind").respond(503)
    response = await http_client.post("/auth/startup/reconcile",
        headers={"Authorization": "Bearer unit-writer"},
        json={"mapping_sha256": fingerprint(startup_config)})
    assert response.status_code == 503
    assert write.call_count == 1


@respx.mock
async def test_startup_login_cannot_bind_and_wrong_subject_is_refused(app,http_client,startup_config):
    c=startup_config
    person=owner_person(c)
    peer=respx.post('https://owner.example.invalid/api/v1/internal/startup/status').mock(return_value=httpx.Response(200,json=person))
    claims={'iss':c['owner']['broker']['issuer'],'aud':c['owner']['broker']['audience'],'sub':'expected','login_provider':'startup-microsoft','entra_tenant_id':c['binding']['entra']['tenant_id'],'entra_object_id':c['binding']['entra']['object_id']}
    async def verified():return dict(claims)
    app.dependency_overrides[deps.get_access_token_claims]=verified
    try:
        result=await http_client.get('/auth/startup/identity')
        assert result.status_code==200,result.text
        assert result.json()['permissions']==[]
        assert peer.calls.last.request.headers['authorization']=='Bearer unit-reader'
        claims['sub']='attacker'
        assert (await http_client.get('/auth/startup/identity')).status_code==403
        assert len(peer.calls)==2
    finally:app.dependency_overrides.pop(deps.get_access_token_claims,None)


@pytest.mark.parametrize(
    ("mode", "status"),
    [("bound", 403), ("unrelated", 200), ("missing-binding", 403), ("explicit-generation", 403)],
)
async def test_startup_tenant_session_requirement(app, http_client, startup_config, monkeypatch, mode, status):
    monkeypatch.delenv("AUTH_SCOPE_GENERATION", raising=False)
    if mode == "missing-binding":
        monkeypatch.delenv("STARTUP_IDENTITY_CONFIG_FILE")
    if mode == "explicit-generation":
        monkeypatch.setenv("AUTH_SCOPE_GENERATION", "local-v1")
    tenant = UUID(startup_config["owner"]["tenant_id"]) if mode == "bound" else uuid4()
    membership = AsyncMock(return_value=TenantSwitchGrant(role_name="member"))
    monkeypatch.setattr(routes, "authorize_tenant_switch", membership)
    monkeypatch.setattr(operator_binding, "provision", AsyncMock())
    app.dependency_overrides[deps.get_access_token_claims] = lambda: {
        "sub": "configured", "email": startup_config["owner"]["profile"]["email"],
    }
    try:
        response = await http_client.post("/auth/switch-tenant", json={"tenant_id": str(tenant)})
        assert response.status_code == status, response.text
        if status == 200:
            assert membership.await_args.args[1] == tenant
            assert response.json()["access_token"]
        else:
            membership.assert_not_awaited()
    finally:
        app.dependency_overrides.pop(deps.get_access_token_claims, None)


def test_startup_scope_seal_comes_from_private_mapping(startup_config,monkeypatch):
    from auth_service.scoped_session import owner_configuration
    monkeypatch.setenv('AUTH_SCOPE_AUTHORITY_URL','https://scope.example.invalid')
    monkeypatch.setenv('AUTH_SCOPE_AUTHORITY_TOKEN','scoped-reader')
    monkeypatch.delenv('AUTH_SCOPE_GENERATION',raising=False)
    monkeypatch.delenv('AUTH_SCOPE_MANIFEST_SHA256',raising=False)
    assert owner_configuration()==('https://scope.example.invalid','scoped-reader','startup-v1',fingerprint(startup_config))


@pytest.mark.parametrize('generation',['existing-authority','startup-v1'])
@respx.mock
async def test_startup_scope_preserves_existing_owner_generation(startup_config,monkeypatch,generation):
    import uuid
    from auth_service.scoped_session import current_scope,ScopeUnavailable
    c=startup_config;org=next(iter(c['binding']['organizations'].values()))
    monkeypatch.setenv('AUTH_SCOPE_AUTHORITY_URL','https://scope.example.invalid')
    monkeypatch.setenv('AUTH_SCOPE_AUTHORITY_TOKEN','scoped-reader')
    monkeypatch.setenv('AUTH_SCOPE_GENERATION','existing-authority')
    monkeypatch.setenv('AUTH_SCOPE_MANIFEST_SHA256','1'*64)
    grant={'subject':'selected','user_id':'00000000-0000-4000-8000-000000000110','tenant_id':org['tenant_id'],
        'organization_id':org['organization_id'],'network_id':c['owner']['network_id'],'role':'admin','can_purchase':False,
        'generation':generation,'manifest_sha256':fingerprint(c) if generation=='startup-v1' else '1'*64}
    peer=respx.post('https://scope.example.invalid/api/v1/internal/organization-authority/check')
    peer.mock(return_value=httpx.Response(200,json=grant))
    result=await current_scope('selected',uuid.UUID(org['tenant_id']),uuid.UUID(org['organization_id']))
    assert result.generation==generation
    peer.mock(return_value=httpx.Response(200,json={**grant,'manifest_sha256':'0'*64}))
    with pytest.raises(ScopeUnavailable):await current_scope('selected',uuid.UUID(org['tenant_id']),uuid.UUID(org['organization_id']))


@pytest.fixture
def synthetic_owner(app, startup_config, tmp_path, monkeypatch):
    from controlplane_api.config import settings
    from controlplane_identity import startup

    config = startup_config
    binding = config['binding']
    del binding['entra']
    config['owner']['tenant_id'] = startup_identity.TEST_OWNER_TENANT
    for org in binding['organizations'].values():
        org['tenant_id'] = startup_identity.TEST_OWNER_TENANT
    binding.update(version=2, keycloak_admin={'realm': 'controlplane', 'enabled': False},
                   oidc={'issuer': startup.TEST_UPSTREAM, 'broker': startup.TEST_BROKER,
                         'subject': str(uuid4()), 'broker_subject': str(uuid4())})
    config['binding_sha256'] = startup.binding_fingerprint(binding)
    config['owner'].update(network_id='hyperme.sh', profile={'email': startup.TEST_OPERATOR_EMAIL},
                           broker={'issuer': startup.TEST_ISSUER, 'audience': 'controlplane-frontend'})
    monkeypatch.setattr(settings, 'keycloak_issuer', startup.TEST_ISSUER)
    monkeypatch.setenv('STARTUP_TEST_OWNER_ENABLED', '1')
    for name, value in {'STARTUP_TEST_OWNER_CONFIG': json.dumps(config), 'AUTH_STARTUP_TOKEN': 'writer',
                        'AUTH_STARTUP_READ_TOKEN': 'reader',
                        'USER_STARTUP_READ_TOKEN': 'status', 'AUTH_IDENTITY_OWNER_TOKEN': 'bind'}.items():
        path = tmp_path / name
        path.write_text(value + '\n')
        path.chmod(0o600)
        monkeypatch.setenv(name + '_FILE', str(path))
    return config


def test_explicit_owner_is_isolated(synthetic_owner, monkeypatch):
    from controlplane_api.config import settings
    from auth_service._startup_contract import validate

    assert not startup_identity.enabled()
    assert startup_identity.configuration() == synthetic_owner
    assert startup_identity.requires_scoped_session(UUID(synthetic_owner['owner']['tenant_id']))
    assert not startup_identity.requires_scoped_session(uuid4())
    monkeypatch.delenv('STARTUP_TEST_OWNER_ENABLED')
    assert not startup_identity.test_owner_enabled()
    with pytest.raises(ValueError):
        startup_identity.configuration()
    monkeypatch.setenv('STARTUP_TEST_OWNER_ENABLED', '1')
    monkeypatch.setattr(settings, 'keycloak_issuer', 'https://auth.hyperme.sh/realms/controlplane')
    with pytest.raises(ValueError):
        validate(synthetic_owner)
    assert startup_identity.configuration()['binding']['version'] == 1


@respx.mock
async def test_signed_owner_and_independent_same_email_login(synthetic_owner, http_client, monkeypatch):
    import time
    from types import SimpleNamespace
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa
    from controlplane_api.config import settings
    from api.infrastructure.security.keycloak_jwt import KeycloakJWTValidator
    from api.infrastructure.security.tenant_session_jwt import try_decode_tenant_session_jwt

    config = synthetic_owner
    owner = config['owner']
    subject = config['binding']['oidc']['broker_subject']
    audience = owner['broker']['audience']
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    validator = KeycloakJWTValidator('https://unused', settings.keycloak_issuer, audience)
    validator._jwks_client = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    monkeypatch.setattr('auth_service.token_validation.get_keycloak_jwt_validator', lambda: validator)
    monkeypatch.setattr(settings, 'keycloak_allowed_audience_set', lambda: frozenset({audience}))
    monkeypatch.setattr(settings, 'keycloak_allowed_azp_set', lambda: frozenset({audience}))
    monkeypatch.setattr(settings, 'oidc_require_mfa', True)

    def login(sub, provider='startup-nightly'):
        now = int(time.time())
        claims = dict(iss=settings.keycloak_issuer, aud=audience, azp=audience, sub=sub,
                      login_provider=provider, email=owner['profile']['email'], amr=['otp'],
                      iat=now, exp=now + 300, terms_and_conditions=now - 60, typ='Bearer')
        return {'Authorization': 'Bearer ' + jwt.encode(claims, key, algorithm='RS256')}

    command = {'mapping_sha256': fingerprint(config)}
    person = dict(command, schema_version=1, status='reconciled', person_id=subject, broker_subject=subject,
                  tenant_id=owner['tenant_id'], network_id=owner['network_id'],
                  organizations=[dict(slug=s, id=o['organization_id'], tenant_id=o['tenant_id'], roles=o['roles'])
                                 for s, o in sorted(config['binding']['organizations'].items())])
    base = 'https://owner.example.invalid/api/v1/internal/'
    read = respx.post(base + 'startup/status').mock(return_value=httpx.Response(200, json=person))
    bind = respx.post(base + 'startup/bind').mock(return_value=httpx.Response(200, json=dict(person, status='bound')))
    for token, status in [('reader', 401), ('unit-writer', 401), ('writer', 200), ('writer', 200)]:
        response = await http_client.post('/auth/startup/reconcile', json=command,
                                          headers={'Authorization': 'Bearer ' + token})
        assert response.status_code == status, response.text
    assert bind.call_count == 2
    assert bind.calls.last.request.headers['authorization'] == 'Bearer bind'
    assert read.calls.last.request.headers['authorization'] == 'Bearer status'
    for invalid in (login(str(uuid4())), login(subject, 'other')):
        assert (await http_client.get('/auth/startup/identity', headers=invalid)).status_code == 403
    assert read.call_count == 2
    headers = login(subject)
    response = await http_client.get('/auth/startup/identity', headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()['permissions'] == []
    assert response.json()['person_id'] == subject
    assert bind.call_count == 2

    org = person['organizations'][0]
    selection = dict(tenant_id=org['tenant_id'], organization_id=org['id'])
    grant = dict(selection, generation='startup-v1', manifest_sha256=fingerprint(config),
                 subject=subject, user_id=subject, role='admin', network_id=owner['network_id'], can_purchase=False)
    scope = respx.post(base + 'startup/scope')
    for code, attempts in ((403, 1), (503, 2)):
        before = scope.call_count
        scope.mock(return_value=httpx.Response(code))
        refused = await http_client.post('/auth/scoped-session', headers=headers, json=selection)
        assert refused.status_code == 503
        assert scope.call_count == before + attempts
    scope.mock(side_effect=[httpx.Response(503), httpx.Response(200, json=grant)])
    response = await http_client.post('/auth/scoped-session', headers=headers, json=selection)
    assert response.status_code == 200, response.text
    session = try_decode_tenant_session_jwt(response.json()['access_token'])
    assert session['organization_id'] == org['id']
    assert session['permissions'] == []
    assert scope.calls.last.request.headers['authorization'] == 'Bearer status'
    assert json.loads(scope.calls.last.request.content) == dict(selection, subject=subject, **command)
    scope.mock(side_effect=None, return_value=httpx.Response(200, json=grant))
    assert (await http_client.post('/auth/scoped-session', headers=login(subject, 'other'), json=selection)).status_code == 403
    foreign = dict(selection, organization_id=str(uuid4()))
    assert (await http_client.post('/auth/scoped-session', headers=headers, json=foreign)).status_code == 403
    assert scope.call_count == 6

    control = dict(tenant_id=startup_identity.CONTROL, organization_id=startup_identity.CONTROL_ORG)
    member = startup_identity.CONTROL_PERSON
    reply = dict(grant, **control, subject=member, user_id=member, role='member',
                 generation=startup_identity.CONTROL_GENERATION)
    scope.mock(return_value=httpx.Response(200, json=reply))
    for invalid in (headers, login(member, 'other')):
        assert (await http_client.post('/auth/scoped-session', headers=invalid, json=control)).status_code == 403
    response = await http_client.post('/auth/scoped-session', headers=login(member), json=control)
    assert response.status_code == 200, response.text
    session = try_decode_tenant_session_jwt(response.json()['access_token'])
    assert session['sub'] == member and session['organization_id'] == startup_identity.CONTROL_ORG
    assert session['permissions'] == []
    for change in (dict(role='admin'), dict(can_purchase=True), dict(generation='startup-v1')):
        scope.mock(return_value=httpx.Response(200, json=dict(reply, **change)))
        response = await http_client.post('/auth/scoped-session', headers=login(member), json=control)
        assert response.status_code == 503


@pytest.mark.parametrize('missing', [False, True])
async def test_ordinary_enrollment_independent_of_test_owner(synthetic_owner, http_client, app, monkeypatch, missing):
    from auth_service.enrollment import EnrollmentGrantResult
    from auth_service.session_store import verify
    from controlplane_tenancy.marketplace import MARKETPLACE_TENANT_ID

    if missing:
        monkeypatch.delenv('STARTUP_TEST_OWNER_CONFIG_FILE')
    subject = str(uuid4())
    app.dependency_overrides[deps.get_access_token_claims] = lambda: {
        'sub': subject, 'email': 'new@example.invalid', 'azp': 'controlplane-frontend',
    }
    monkeypatch.setattr(routes, 'grant_held_roles', AsyncMock(return_value=EnrollmentGrantResult(('renter',), ())))
    monkeypatch.setattr(routes, 'authorize_tenant_switch', AsyncMock(
        return_value=TenantSwitchGrant(role_name='user', groups=('renter',))))
    selection = {'tenant_id': str(MARKETPLACE_TENANT_ID)}
    try:
        grant = await http_client.post('/auth/enrollment/grant', json=dict(selection, held_roles=['renter']))
        assert grant.status_code == 200
        response = await http_client.post('/auth/switch-tenant', json=selection)
        assert response.status_code == 200, response.text
        claims = verify(response.json()['access_token'], purposes=('renter',))
        assert claims['sub'] == subject and claims['tenant_id'] == selection['tenant_id']
    finally:
        app.dependency_overrides.pop(deps.get_access_token_claims, None)
