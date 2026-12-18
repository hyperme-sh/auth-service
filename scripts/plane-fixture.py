"""Isolated HTTPS contract peer used by the Auth container checks."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import ssl
import tempfile
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        valid = (self.path == "/api/v1/hypermesh/internal/auth/issuances/ready"
                 and self.headers.get("Authorization") == "Bearer " + os.environ["FIXTURE_TOKEN"])
        self.send_response(204 if valid else 403)
        self.end_headers()

    def do_POST(self):
        if (self.path != "/api/v1/hypermesh/internal/auth/issuances" or
                self.headers.get("Authorization") != "Bearer " + os.environ["FIXTURE_TOKEN"]):
            self.send_error(403)
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert set(body) == {"token_sha256", "tenant_id", "events"}
        digest = body["token_sha256"]
        assert re.fullmatch("[a-f0-9]{64}", digest)
        tenant = body["tenant_id"] or uuid.UUID(int=0)
        operation = uuid.uuid5(uuid.NAMESPACE_URL, f"auth-service:{tenant}:{digest}")
        ids = [str(uuid.uuid5(operation, e["event_type"])) for e in body["events"]]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(json.dumps({"issuance_id": str(operation), "event_ids": ids}).encode())


key = ec.generate_private_key(ec.SECP256R1())
host = os.environ["FIXTURE_HOST"]
name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
now = datetime.now(timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256()))
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
with tempfile.NamedTemporaryFile() as bundle:
    bundle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    bundle.write(cert.public_bytes(serialization.Encoding.PEM))
    bundle.flush()
    context.load_cert_chain(bundle.name)
server = HTTPServer(("", 8443), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True)
print(cert.public_bytes(serialization.Encoding.PEM).decode(), flush=True)
server.serve_forever()
