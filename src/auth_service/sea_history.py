"""Attest browser-signed SociACL genesis and issuer links after OIDC verification."""
import base64
import hashlib
import os
import time

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

ORDER = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)


class History(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    issuedAt: int = Field(ge=1, le=9007199254740)
    epub: str = Field(pattern=r"^[A-Za-z0-9_-]{43}[.][A-Za-z0-9_-]{43}$")
    genesisSig: str = Field(pattern=r"^[A-Za-z0-9_-]{128}$")
    linkSig: str = Field(pattern=r"^[A-Za-z0-9_-]{128}$")


def public(value, curve):
    x, y = (int.from_bytes(base64.urlsafe_b64decode(v + "="), "big") for v in value.split("."))
    return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()


def verify(key, signature, *fields):
    parts = [field.encode() for field in fields]
    message = b"".join(len(part).to_bytes(4, "little") + part for part in parts)
    raw = base64.urlsafe_b64decode(signature)
    r, s = int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big")
    if s > ORDER // 2:
        raise InvalidSignature
    key.verify(utils.encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA384()))


def witness(key, payload):
    token = jwt.encode(payload, key, algorithm="ES384", headers={"kid": "sea-enrollment-v1"})
    body, signature = token.rsplit(".", 1)
    raw = base64.urlsafe_b64decode(signature)
    s = int.from_bytes(raw[48:], "big")
    canonical = raw[:48] + min(s, ORDER - s).to_bytes(48, "big")
    return body + "." + base64.urlsafe_b64encode(canonical).decode()


def attest(body, credential):
    history = body.history
    at = history.issuedAt
    if not 0 <= int(time.time()) - at <= 120:
        raise HTTPException(403, "Expired history proof")
    principal = body.principal
    nonce = hashlib.sha256(body.challenge.encode()).hexdigest()
    try:
        key = public(principal, ec.SECP384R1())
        public(history.epub, ec.SECP256R1())
        verify(key, history.genesisSig, "sociacl-genesis-epub-v1", principal, history.epub, str(at))
        verify(key, history.linkSig, "sociacl-link-oidc-v1", principal, credential["iss"],
               credential["tenant"], credential["sub"], str(at), nonce)
    except (ValueError, InvalidSignature):
        raise HTTPException(403, "Invalid history proof") from None
    try:
        private = serialization.load_der_private_key(base64.b64decode(
            os.environ["SEA_HISTORY_SIGNER_DER"], validate=True), password=None)
        if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP384R1):
            raise ValueError()
    except (KeyError, TypeError, ValueError):
        raise HTTPException(503, "Enrollment witness unavailable") from None
    common = dict(principal=principal, iat=at, exp=at + 300)
    return dict(**history.model_dump(), sub=credential["sub"],
                genesisAttest=witness(private, dict(common, typ="sociacl-genesis-epub-attest-v1", epub=history.epub)),
                linkAttest=witness(private, dict(common, typ="sociacl-oidc-attest-v1", nonce=nonce, **credential)))
