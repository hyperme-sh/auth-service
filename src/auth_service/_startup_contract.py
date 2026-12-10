"""Auth accepts the Entra startup binding for human operator login."""
from controlplane_identity import startup
from controlplane_identity.startup import InvalidBinding, fields, identifier, sea_key, unique_object

__all__ = [
    "InvalidBinding", "fields", "identifier", "sea_key", "unique_object",
    "validate", "load", "fingerprint", "verify_claims",
]


def _entra(mapping):
    if mapping["binding"]["version"] != 1:
        raise InvalidBinding()
    return mapping


def validate(value):
    return _entra(startup.validate(value))


def load(path):
    return _entra(startup.load(path))


def fingerprint(value):
    return startup.fingerprint(validate(value))


def verify_claims(config, claims, *, expected_subject=None):
    return startup.verify_claims(validate(config), claims, expected_subject=expected_subject)
