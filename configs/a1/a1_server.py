"""Lab A1 policy endpoint for TS 104 105 A1.x tests.

Enforces:
  - TLS 1.2+ (no HTTP/1.0, no plaintext)
  - mTLS: client certs must be signed by /certs/ca.crt
  - OAuth 2.0 Bearer: HS256 JWT signed with /certs/token-secret

Not a full A1 implementation — just enough to verify the security controls.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

CERT_DIR = Path("/certs")
CA = CERT_DIR / "ca.crt"
CERT = CERT_DIR / "server.crt"
KEY = CERT_DIR / "server.key"
SECRET = (CERT_DIR / "token-secret").read_bytes().strip()
LISTEN = ("0.0.0.0", 9443)


def _b64url_decode(s: str) -> bytes:
    pad = "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s + pad)


def verify_jwt(token: str) -> dict | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64))
    except Exception:
        return None
    if header.get("alg") != "HS256":
        return None
    signing_input = f"{header_b64}.{payload_b64}".encode()
    expected = hmac.new(SECRET, signing_input, hashlib.sha256).digest()
    try:
        got = _b64url_decode(sig_b64)
    except Exception:
        return None
    if not hmac.compare_digest(expected, got):
        return None
    try:
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        return None
    exp = payload.get("exp")
    if exp and int(exp) < int(time.time()):
        return None
    return payload


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[a1] " + fmt % args + "\n")

    def _json(self, code: int, body: dict):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def _auth_ok(self) -> tuple[bool, dict | str]:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False, "missing Bearer token"
        claims = verify_jwt(auth.split(" ", 1)[1])
        if not claims:
            return False, "invalid or expired token"
        return True, claims

    def do_GET(self):
        if self.path == "/healthz":
            return self._json(200, {"status": "ok"})
        ok, info = self._auth_ok()
        if not ok:
            self._json(401, {"error": info})
            return
        if self.path.rstrip("/") == "/A1-P/v2/policytypes":
            return self._json(200, {
                "policy-types": ["qos-1", "traffic-steering-v1"],
                "sub": info.get("sub"),
            })
        self._json(404, {"error": "not found", "path": self.path})

    def do_PUT(self):
        ok, info = self._auth_ok()
        if not ok:
            return self._json(401, {"error": info})
        self._json(202, {"accepted-by": info.get("sub")})


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(CERT), str(KEY))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(str(CA))
    httpd = ThreadingHTTPServer(LISTEN, Handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    print(f"[a1] listening on https://{LISTEN[0]}:{LISTEN[1]} (TLS1.2+, mTLS, JWT)",
          file=sys.stderr, flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
