"""Separate the Entra deployment from the explicitly configured TEST broker."""
import os

from controlplane_api.config import settings
from controlplane_identity import startup
from controlplane_identity.startup import InvalidBinding, fields, identifier, sea_key, unique_object

TEST_OWNER_TENANT = "5554b4d4-13c6-56d8-82b5-8502cb6fa20f"

__all__ = [
    "InvalidBinding", "fields", "identifier", "sea_key", "unique_object",
    "validate", "load", "fingerprint", "verify_claims",
]


def test_issuer():
    return settings.keycloak_issuer.rstrip("/") == startup.TEST_ISSUER


def test_owner_enabled():
    return test_issuer() and os.environ.get("STARTUP_TEST_OWNER_ENABLED") == "1"


def _selected(mapping):
    if test_issuer() and (not test_owner_enabled() or mapping["owner"]["tenant_id"] != TEST_OWNER_TENANT):
        raise InvalidBinding()
    if mapping["binding"]["version"] != (2 if test_issuer() else 1):
        raise InvalidBinding()
    return mapping


def validate(value):
    return _selected(startup.validate(value))


def load(path):
    return _selected(startup.load(path))


def fingerprint(value):
    return startup.fingerprint(validate(value))


def verify_claims(config, claims, *, expected_subject=None):
    return startup.verify_claims(validate(config), claims, expected_subject=expected_subject)
