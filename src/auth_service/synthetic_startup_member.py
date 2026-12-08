"""Read-only identity resolution for the dedicated synthetic TEST broker."""
import asyncio
import hashlib
import json
import os
from time import time
from uuid import UUID

import jwt
from controlplane_api.config import settings
from controlplane_identity.account_lifecycle import require_open_account

from auth_service._startup_contract import InvalidBinding, fields, identifier, sea_key, unique_object
from auth_service.claims import mfa_satisfied
from auth_service.keycloak_oidc import introspect_access_token
from auth_service.session_membership import authorize_session_member

ISSUER = 'https://auth.test.hyperme.sh/realms/controlplane'
AUDIENCE = 's3rch-startup-nightly'
PROVIDER = 'startup-nightly'
TENANT = '8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d'
CONFIG = 'STARTUP_TEST_NIGHTLY_MEMBER_CONFIG'
JWKS = jwt.PyJWKClient(ISSUER + '/protocol/openid-connect/certs', timeout=5)


def binding():
    value = os.environ.get(CONFIG)
    if settings.keycloak_issuer != ISSUER or not value or len(value) > 16384:
        raise InvalidBinding()
    raw = (value.rstrip('\n') + '\n').encode()
    if len(raw) > 16384:
        raise InvalidBinding()
    mapping = json.loads(raw, object_pairs_hook=unique_object)
    fields(mapping, ('version', 'environment', 'tenant_id', 'network_id', 'broker', 'sea_public_key'))
    broker = mapping['broker']
    fields(broker, ('issuer', 'audience', 'subject', 'provider'))
    if (type(mapping['version']) is not int or mapping['version'] != 1
            or (mapping['environment'], mapping['tenant_id'], mapping['network_id']) != ('test', TENANT, 'hyperme.sh')
            or (broker['issuer'], broker['audience'], broker['provider']) != (ISSUER, AUDIENCE, PROVIDER)):
        raise InvalidBinding()
    identifier(broker['subject'])
    sea_key(mapping['sea_public_key'])
    return mapping, hashlib.sha256(raw).hexdigest()


def verified_bearer(token):
    if not 0 < len(token) <= 16384:
        raise InvalidBinding()
    key = JWKS.get_signing_key_from_jwt(token)
    claims = jwt.decode(token, key.key, algorithms=['RS256'], issuer=ISSUER, audience=AUDIENCE,
                        options={'require': ['iat', 'exp', 'sub', 'iss', 'aud']})
    if (claims.get('typ') != 'Bearer' or claims.get('azp') != AUDIENCE
            or claims.get('login_provider') != PROVIDER or 'purpose' in claims
            or 'spanopticon_auth' in claims or not mfa_satisfied(claims)):
        raise InvalidBinding()
    require_open_account(claims)
    return claims


async def resolve(token):
    mapping, digest = binding()
    subject = mapping['broker']['subject']
    claims = await asyncio.to_thread(verified_bearer, token)
    if claims['sub'] != subject:
        raise InvalidBinding()
    if settings.auth_token_validation_mode == "introspection":
        status = await introspect_access_token(token)
        if status.get("active") is not True:
            raise InvalidBinding()
    member = await authorize_session_member(subject, UUID(TENANT))
    if member is None or claims['exp'] <= time() or binding() != (mapping, digest):
        raise InvalidBinding()
    return {
        'schema_version': 1, 'status': 'resolved', 'permissions': [], 'organizations': [],
        'person_id': str(member.user_id), 'broker_subject': subject,
        'oidc': {'provider': PROVIDER, 'subject': subject},
        'tenant_id': TENANT, 'network_id': mapping['network_id'],
        'sea_public_key': mapping['sea_public_key'], 'binding_sha256': digest, 'mapping_sha256': digest,
    }
