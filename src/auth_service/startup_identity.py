"""Startup binding uses User commands; verified login never creates a person."""
import asyncio
import os
import uuid
from urllib.parse import urlsplit
from pathlib import Path
import httpx
from controlplane_identity import startup
from ._startup_contract import (
    TEST_OWNER_TENANT, load, fingerprint, verify_claims, validate, test_issuer, test_owner_enabled,
)


CONTROL = "dc0c18ce-4f02-5cf7-9a0b-240d465d1ce9"
CONTROL_ORG = "d7413821-719a-56e3-a95c-cd7abf4ee8be"
CONTROL_PERSON = "b24cd3a7-1c56-5504-8f67-6aa93f6f21e4"
CONTROL_GENERATION = "gateway-control-v1"


def enabled():
    return os.environ.get('STARTUP_IDENTITY_ENABLED') == '1' and not test_issuer()


def test_owner_tenant(tenant_id):
    return test_owner_enabled() and str(tenant_id) == TEST_OWNER_TENANT


def configuration():
    if test_owner_enabled():
        return load(Path(os.environ.get('STARTUP_TEST_OWNER_CONFIG_FILE', '')))
    if not enabled():
        raise ValueError('Startup identity is not enabled')
    return load(Path(os.environ.get('STARTUP_IDENTITY_CONFIG_FILE', '')))


def credential(name):
    path = os.environ.get(name + '_FILE')
    if not test_owner_enabled() or path is None:
        return os.environ.get(name, '')
    try:
        raw = startup.read_private(Path(path))
        if len(raw) <= startup.MAX_BYTES:
            return raw.decode('ascii').rstrip('\n')
    except (OSError, ValueError):
        return ''  # Unreadable mounts must never fall back to an environment credential.
    return ''


def verify_test_scope(claims, grant):
    if grant.generation == CONTROL_GENERATION:
        if not test_owner_enabled():
            raise ValueError('TEST broker required')
        config = configuration()
        broker = config['owner']['broker']
        audience = claims.get('aud')
        if isinstance(audience, str):
            audience = [audience]
        if (claims.get('sub') != CONTROL_PERSON or claims.get('iss') != broker['issuer']
                or claims.get('login_provider') != startup.TEST_BROKER
                or claims.get('azp') != broker['audience'] or 'purpose' in claims or 'spanopticon_auth' in claims
                or not isinstance(audience, list) or not 1 <= len(audience) <= 32
                or not all(isinstance(item, str) for item in audience)
                or len(set(audience)) != len(audience) or broker['audience'] not in audience
                or grant.manifest_sha256 != fingerprint(config)):
            raise ValueError('Gateway control broker mismatch')
        return
    if not test_owner_enabled() or grant.generation != 'startup-v1':
        return
    config = configuration()
    verify_claims(config, claims, expected_subject=str(grant.user_id))
    if grant.manifest_sha256 != fingerprint(config):
        raise ValueError('Startup grant differs from TEST binding')


def requires_scoped_session(tenant_id: uuid.UUID) -> bool:
    if os.environ.get('AUTH_SCOPE_GENERATION'):
        return True
    # Never make marketplace enrollment depend on the synthetic mapping file.
    if test_owner_enabled():
        return test_owner_tenant(tenant_id) or str(tenant_id) == CONTROL
    if not enabled():
        return False
    try:
        owner_tenant = configuration()['owner']['tenant_id']
    except (OSError, ValueError):
        # An unreadable binding cannot establish which tenant may use the old flow.
        return True
    return str(tenant_id) == owner_tenant


async def owner(operation, config, **payload):
    url = os.environ.get('AUTH_IDENTITY_OWNER_URL','').rstrip('/')
    token_name = 'AUTH_IDENTITY_OWNER_TOKEN' if operation == 'bind' else 'USER_STARTUP_READ_TOKEN'
    token = credential(token_name)
    if not url or not token: raise ValueError('Startup owner configuration unavailable')
    parsed = urlsplit(url)
    local = parsed.hostname in ('localhost','127.0.0.1','::1')
    if (parsed.scheme != 'https' and not (local and parsed.scheme == 'http') or
        not parsed.hostname or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment):
        raise ValueError('Verified startup owner endpoint required')
    async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
        response = await client.post(url+'/api/v1/internal/startup/'+operation,
            json={'mapping_sha256':fingerprint(config), **payload}, headers={'Authorization':'Bearer '+token})
        response.raise_for_status()
        return response.json()


def checked_person(config, person):
    config=validate(config)
    if (not isinstance(person,dict) or person.get('schema_version') != 1 or
        person.get('mapping_sha256') != fingerprint(config) or person.get('status') != 'reconciled' or
        person.get('tenant_id') != config['owner']['tenant_id'] or person.get('network_id') != config['owner']['network_id']):
        raise ValueError('User mapping conflicts with startup configuration')
    try:
        if str(uuid.UUID(person['person_id'])) != person['person_id']: raise ValueError()
        organizations = person['organizations']
        expected = [{'slug':slug, 'id':org['organization_id'], 'tenant_id':org['tenant_id'], 'roles':org['roles']}
                    for slug,org in sorted(config['binding']['organizations'].items())]
        if organizations != expected: raise ValueError()
        if any(o['tenant_id'] != config['owner']['tenant_id'] for o in organizations): raise ValueError()
        subject = person.get('broker_subject')
        if config['binding']['version'] == 2:
            expected_subject = config['binding']['oidc']['broker_subject']
            if person['person_id'] != expected_subject or subject not in (None, expected_subject):
                raise ValueError()
        if subject is not None and (not isinstance(subject,str) or not subject.strip() or len(subject)>255): raise ValueError()
    except (ValueError,KeyError,TypeError):
        raise ValueError('User identity or organization mapping conflicts') from None
    return person


async def read_owner_status(config):
    """Keep the read and any retry inside ACL's ten-second request budget."""
    if not test_owner_enabled():
        return await owner('status', config)
    async with asyncio.timeout(8):
        try:
            return await owner('status', config)
        except httpx.HTTPStatusError as error:
            if error.response.status_code != 503:
                raise
        await asyncio.sleep(0.5)
        return await owner('status', config)


async def reconcile(config):
    person = checked_person(config, await read_owner_status(config))
    subject = person.get('broker_subject') or person['person_id']
    bound = await owner('bind',config,subject=subject)
    if (bound.get('mapping_sha256') != fingerprint(config) or bound.get('person_id') != person['person_id'] or
        bound.get('broker_subject') != subject or bound.get('status') != 'bound'):
        raise ValueError('Bound person differs from the selected mapping')
    return {**person, 'broker_subject':subject, 'status':'bound', 'permissions':[]}


async def resolve(config, claims):
    # This function accepts claims only from the existing signature-verifying
    # dependency. Check the immutable tuple before contacting the owner.
    verify_claims(config,claims)
    person = checked_person(config,await owner('status',config))
    if not person.get('broker_subject'): raise ValueError('Startup broker binding is incomplete')
    verify_claims(config,claims,expected_subject=person['broker_subject'])
    binding = config['binding']
    if binding['version'] == 2:
        provider_identity = {'oidc': {'provider': binding['oidc']['broker'], 'subject': binding['oidc']['subject']}}
    else:
        provider_identity = {'entra': {key: binding['entra'][key] for key in ('tenant_id', 'object_id')}}
    return {**person, **provider_identity, 'status':'resolved', 'permissions':[],
            'sea_public_key':binding['sea_public_key'], 'binding_sha256':config['binding_sha256']}


async def status(config):
    person = checked_person(config, await read_owner_status(config))
    if not person.get('broker_subject'): raise ValueError('Startup broker binding is incomplete')
    return {**person, 'status':'bound', 'permissions':[]}
