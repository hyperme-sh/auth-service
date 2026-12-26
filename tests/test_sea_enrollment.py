import base64
from unittest.mock import AsyncMock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth_service import sea_enrollment as sea


def encode(n):
    return base64.urlsafe_b64encode(n.to_bytes(48, "big")).decode()


def test_complete_checks_fresh_account_and_key(monkeypatch):
    key = ec.generate_private_key(ec.SECP384R1())
    point = key.public_key().public_numbers()
    principal = encode(point.x) + "." + encode(point.y)
    user = {"account": "a" * 64, "tenant": "test"}
    nonce = "c" * 43
    message = f"s3rch-sea-v1\n{user['account']}\n{nonce}\n{principal}"
    signature = key.sign(message.encode(), ec.ECDSA(hashes.SHA384()))
    body = dict(principal=principal, challenge=nonce,
                signature="".join(map(encode, utils.decode_dss_signature(signature))))
    app = FastAPI()
    app.include_router(sea.router)
    app.dependency_overrides[sea.identity] = lambda: user
    call = AsyncMock(return_value={"principal": principal})
    monkeypatch.setattr(sea, "plane", call)
    with TestClient(app) as browser:
        url = "/auth/sea/complete"
        assert browser.post(url, json={**body, "priv": "never"}).status_code == 422
        assert browser.post(url, json={**body, "challenge": "d" * 43}).status_code == 403
        user["account"] = "b" * 64
        assert browser.post(url, json=body).status_code == 403
        call.assert_not_awaited()
        user["account"] = "a" * 64
        assert browser.post(url, json=body).json() == {"principal": principal, "currentKey": principal}
        call.assert_awaited_once_with("complete", dict(user, challenge=nonce, principal=principal))


def test_no_bearer_or_wrong_origin(monkeypatch):
    monkeypatch.setenv("KEYCLOAK_ISSUER", "https://issuer.example")
    monkeypatch.setenv("SEA_BROWSER_ORIGIN", "https://site.example")
    monkeypatch.setenv("SEA_ENROLLMENT_TENANT_ID", "test")
    app = FastAPI()
    app.include_router(sea.router)
    with TestClient(app) as browser:
        url = "/auth/sea/challenge"
        assert browser.post(url, json={}).status_code == 403
        assert browser.post(url, json={}, headers={"Origin": "https://site.example"}).status_code == 401


def test_enforce_issuer_mfa_and_active_token(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    monkeypatch.setenv("KEYCLOAK_ISSUER", "https://issuer.example")
    monkeypatch.setenv("SEA_BROWSER_ORIGIN", "https://site.example")
    monkeypatch.setenv("SEA_ENROLLMENT_TENANT_ID", "d0947494-3974-46c4-926a-e5d3d7483d5d")
    monkeypatch.setattr(sea, "settings", SimpleNamespace(auth_token_validation_mode="introspection"))
    monkeypatch.setattr(sea, "jwks", Mock())
    monkeypatch.setattr(sea.jwt, "decode", Mock(return_value={"sub": "user", "azp": sea.CLIENT, "typ": "Bearer"}))
    monkeypatch.setattr(sea, "mfa_satisfied", lambda _: False)
    introspect = AsyncMock(return_value={"active": False})
    monkeypatch.setattr(sea, "introspect_access_token", introspect)
    app = FastAPI()
    app.include_router(sea.router)
    headers = {"Origin": "https://site.example", "Authorization": "Bearer fixture"}
    with TestClient(app) as browser:
        assert browser.post("/auth/sea/challenge", json={}, headers=headers).status_code == 401
        introspect.assert_not_awaited()
        monkeypatch.setattr(sea, "mfa_satisfied", lambda _: True)
        assert browser.post("/auth/sea/challenge", json={}, headers=headers).status_code == 401
        introspect.assert_awaited_once()
        introspect.return_value = {"active": True}
        monkeypatch.setattr(sea, "require_open_account", Mock())
        plane = AsyncMock(return_value={"challenge": "c" * 43, "principal": None})
        monkeypatch.setattr(sea, "plane", plane)
        first = browser.post("/auth/sea/challenge", json={}, headers=headers)
        assert first.status_code == 200
        monkeypatch.setenv("SEA_ENROLLMENT_TENANT_ID", "D0947494-3974-46C4-926A-E5D3D7483D5D")
        second = browser.post("/auth/sea/challenge", json={}, headers=headers)
        assert second.status_code == 200
        assert first.json()["account"] == second.json()["account"]
        monkeypatch.setenv("SEA_ENROLLMENT_TENANT_ID", "invalid")
        assert browser.post("/auth/sea/challenge", json={}, headers=headers).status_code == 503
        assert plane.await_count == 2


def test_production_origins_are_exact_and_issuer_bound(monkeypatch):
    monkeypatch.setenv("KEYCLOAK_ISSUER", "https://auth.hyperme.sh/realms/controlplane")
    monkeypatch.setenv("SEA_ENROLLMENT_TENANT_ID", "d0947494-3974-46c4-926a-e5d3d7483d5d")
    monkeypatch.setenv("SEA_BROWSER_ORIGIN", "https://s3r.ch")
    app = FastAPI()
    app.include_router(sea.router)
    with TestClient(app) as browser:
        path = "/auth/sea/challenge"
        for origin in ("https://s3r.ch", "https://www.s3r.ch"):
            assert browser.post(path, json={}, headers={"Origin": origin}).status_code == 401
        for origin in ("https://s3r.ch/", "https://test.s3r.ch", "https://s3r.ch.example"):
            assert browser.post(path, json={}, headers={"Origin": origin}).status_code == 403
        headers = [("Origin", "https://s3r.ch"), ("Origin", "https://www.s3r.ch")]
        assert browser.post(path, json={}, headers=headers).status_code == 403
        monkeypatch.setenv("SEA_BROWSER_ORIGIN", "https://test.s3r.ch")
        assert browser.post(path, json={}).status_code == 503


def test_history_binds_credential_and_nonce(monkeypatch):
    import hashlib
    import time
    import jwt
    import pytest
    from cryptography.hazmat.primitives import serialization
    from fastapi import HTTPException
    from auth_service.sea_history import ORDER, attest

    key = ec.generate_private_key(ec.SECP384R1())
    witness = ec.generate_private_key(ec.SECP384R1())
    der = witness.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    monkeypatch.setenv("SEA_HISTORY_SIGNER_DER", base64.b64encode(der).decode())
    point = key.public_key().public_numbers()
    principal = encode(point.x) + "." + encode(point.y)
    enc = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    epub = ".".join(base64.urlsafe_b64encode(n.to_bytes(32, "big")).decode().rstrip("=") for n in (enc.x, enc.y))
    at = int(time.time())
    credential = dict(iss="https://issuer.test", tenant="tenant", sub="alice")
    challenge = "c" * 43
    nonce = hashlib.sha256(challenge.encode()).hexdigest()

    def sign(*fields):
        data = b"".join(len(f).to_bytes(4, "little") + f.encode() for f in fields)
        r, s = utils.decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA384())))
        return encode(r) + encode(min(s, ORDER - s))

    body = sea.Completion(principal=principal, challenge=challenge, signature="a"*128, history=dict(
        issuedAt=at, epub=epub, genesisSig=sign("sociacl-genesis-epub-v1", principal, epub, str(at)),
        linkSig=sign("sociacl-link-oidc-v1", principal, *credential.values(), str(at), nonce)))
    history = attest(body, credential)
    for field in ("linkAttest", "genesisAttest"):
        claims = jwt.decode(history[field], witness.public_key(), algorithms=["ES384"])
        assert claims["principal"] == principal
    with pytest.raises(HTTPException):
        attest(body, credential | {"sub": "bob"})
    body.challenge = "d" * 43
    with pytest.raises(HTTPException):
        attest(body, credential)
