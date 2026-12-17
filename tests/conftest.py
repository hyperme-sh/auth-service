from __future__ import annotations

import uuid

import historical_db_fixture  # noqa: F401; verified test-only migration snapshot

import pytest

from api.core import config as api_config
from api.infrastructure.security import keycloak_jwt as kc_jwt


@pytest.fixture(autouse=True)
def _clear_keycloak_validator_cache() -> None:
    kc_jwt._validator_singleton.cache_clear()
    yield
    kc_jwt._validator_singleton.cache_clear()


@pytest.fixture
def event_sink() -> list:
    return []


@pytest.fixture
def app(event_sink, monkeypatch):
    # Route/JWT unit tests isolate the external owner. Native enrollment tests
    # use the actual owner router and PostgreSQL instead of this fixture.
    from auth_service import identity_owner
    async def owner(operation, **payload):
        if operation not in {'provision-operator'}:
            raise AssertionError('Unexpected identity-owner operation: ' + operation)
        return None
    monkeypatch.setattr(identity_owner, 'call', owner)
    monkeypatch.setattr(api_config.settings, "keycloak_issuer", "http://keycloak.test/realms/demo")
    monkeypatch.setattr(api_config.settings, "keycloak_jwks_url", "http://keycloak.test/jwks")
    monkeypatch.setattr(api_config.settings, "keycloak_client_id", "test-client")
    monkeypatch.setattr(api_config.settings, "keycloak_client_secret", "test-secret")
    monkeypatch.setattr(
        api_config.settings,
        "auth_oidc_redirect_uri",
        "http://client.test/oauth/callback",
    )
    monkeypatch.setattr(api_config.settings, "database_url", "postgresql+asyncpg://x:x@localhost:1/x")
    monkeypatch.setattr(api_config.settings, "oidc_require_mfa", False)
    monkeypatch.setattr(api_config.settings, "auth_token_validation_mode", "jwt")
    monkeypatch.setattr(
        api_config.settings,
        "api_key_exchange_jwt_secret",
        "test-api-key-exchange-secret-min-32-chars!!",
    )

    from auth_service import outbox
    from controlplane_events.contracts import validate_event_envelope
    from controlplane_events.envelope import ControlPlaneEventEnvelope
    async def observed(*, token, tenant_id, event_type, payload):
        envelope = ControlPlaneEventEnvelope(service='auth-service', tenant_id=tenant_id, event_type=event_type, payload=payload)
        validate_event_envelope(envelope)
        event_sink.append({'tenant_id':tenant_id,'event_type':event_type,'payload':payload})
    monkeypatch.setattr(outbox, 'publish_auth_event', observed)
    from auth_service.app import create_app

    return create_app(test_event_sink=event_sink, enable_db_middleware=False)


@pytest.fixture
async def http_client(app):
    import httpx
    from asgi_lifespan import LifespanManager

    async with LifespanManager(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


@pytest.fixture
def tenant_uuid() -> uuid.UUID:
    return uuid.UUID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")




@pytest.fixture(scope="session")
def auth_postgres_url():
    from testcontainers.postgres import PostgresContainer
    with PostgresContainer("postgres:17.12-alpine@sha256:af0fdbc877fc571fd90e131fc083cd84b6ab35e2123a34192592c016cffb8428", driver="psycopg") as container:
        yield container.get_connection_url().replace('+psycopg', '+asyncpg')
