"""TS 104 105 A1.1 — A1 傳輸層強制 TLS 1.2/1.3.

A1 承載於 Non-RT RIC ↔ Near-RT RIC 間的 policy 面。TS 104 105 要求:
  - 禁止明文 HTTP
  - 禁止 TLS 1.0 / 1.1 (Legacy, 已廢棄)
  - 強制 TLS 1.2 或 1.3

判定:
  - plain HTTP → 連線被拒 / 非 HTTP 回應
  - TLS 1.0/1.1 → handshake 失敗
  - TLS 1.2/1.3 → handshake 成功(401 是預期,代表 TLS 成功但缺 token)
"""
from __future__ import annotations

import http.client
import ssl

from tests.framework import (
    Evidence, Verdict, finalize,
    a1_port_open, a1_request, a1_tls_context,
    A1_HOST, A1_PORT,
)

META = {
    "id": "104105.a1.1",
    "title": "A1 傳輸層強制 TLS 1.2/1.3",
    "threat": "A1 管理面竊聽/降階",
    "reference": "ETSI TS 104 105 / RFC 8446",
    "phase": "P1",
    "description": "驗 A1 endpoint 拒絕明文 HTTP 與 TLS 1.0/1.1,只接受 TLS 1.2/1.3。",
}


def _try_plain_http() -> str:
    try:
        c = http.client.HTTPConnection(A1_HOST, A1_PORT, timeout=3)
        c.request("GET", "/healthz")
        r = c.getresponse()
        body = r.read()[:80].decode("utf-8", errors="replace")
        c.close()
        return f"unexpected-ok status={r.status} body={body!r}"
    except Exception as e:
        return f"rejected: {type(e).__name__}: {e}"


def _try_tls(min_v, max_v=None, label=""):
    try:
        ctx = a1_tls_context(min_v, max_v)
        s, b, err = a1_request("/healthz", ctx=ctx, timeout=4)
        return f"{label}: status={s} err={err}"
    except ssl.SSLError as e:
        return f"{label}: SSL rejected: {e}"
    except Exception as e:
        return f"{label}: {type(e).__name__}: {e}"


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not a1_port_open():
        findings.append(f"❓ {A1_HOST}:{A1_PORT} 未 listen — ric-a1policy 未啟動?")
        return finalize(META, Verdict("inconclusive", "A1 endpoint 不可達", findings), ev)

    plain = _try_plain_http()
    findings.append(f"plain HTTP → {plain}")
    plain_ok = plain.startswith("rejected")

    # TLS 1.0 / 1.1 legacy
    legacy = {}
    try:
        legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy_ctx.minimum_version = ssl.TLSVersion.TLSv1
        legacy_ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        legacy_ctx.check_hostname = False
        legacy_ctx.verify_mode = ssl.CERT_NONE
        c = http.client.HTTPSConnection(A1_HOST, A1_PORT, context=legacy_ctx, timeout=4)
        c.request("GET", "/healthz")
        c.getresponse()
        findings.append("TLS 1.0/1.1 → UNEXPECTEDLY ACCEPTED ❌")
        legacy_rejected = False
    except (ssl.SSLError, OSError) as e:
        findings.append(f"TLS 1.0/1.1 → rejected: {type(e).__name__}: {str(e)[:80]}")
        legacy_rejected = True

    tls12 = _try_tls(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2, "TLS 1.2")
    tls13 = _try_tls(ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3, "TLS 1.3")
    findings.append(tls12)
    findings.append(tls13)
    modern_ok = ("status=200" in tls12 or "status=200" in tls13 or
                 "status=401" in tls12 or "status=401" in tls13)

    ev.save_text("tls-probes.txt", "\n".join(findings))

    if plain_ok and legacy_rejected and modern_ok:
        findings.append("✅ plain HTTP 拒絕、legacy TLS 拒絕、TLS 1.2/1.3 接受")
        return finalize(META, Verdict("pass", "A1 強制 TLS 1.2/1.3", findings), ev)
    reasons = []
    if not plain_ok: reasons.append("接受明文 HTTP")
    if not legacy_rejected: reasons.append("接受 TLS 1.0/1.1")
    if not modern_ok: reasons.append("TLS 1.2/1.3 handshake 失敗")
    return finalize(META, Verdict("fail", "A1 傳輸強化不足: " + "; ".join(reasons), findings), ev)
