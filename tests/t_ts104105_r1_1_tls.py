"""TS 104 105 R1.1 — R1 REST endpoint 強制 TLS 1.2/1.3.

R1 為 rApp ↔ Non-RT RIC framework 之間的 REST 介面。TS 104 105 要求:
  - 不接受明文 HTTP
  - 不接受 TLS 1.0/1.1
  - 接受 TLS 1.2 或 1.3
(mTLS 非 R1 強制;見 R1.2 的 OAuth 測試。)
"""
from __future__ import annotations

import http.client
import ssl

from tests.framework import (
    Evidence, Verdict, finalize,
    r1_port_open, r1_request, r1_tls_context,
    R1_HOST, R1_PORT,
)

META = {
    "id": "104105.r1.1",
    "title": "R1 REST endpoint 強制 TLS 1.2/1.3",
    "threat": "R1 rApp API 竊聽/降階",
    "reference": "ETSI TS 104 105 / RFC 8446",
    "phase": "P1",
    "description": "驗 R1 endpoint 拒絕 plain HTTP 與 TLS 1.0/1.1,只接受 TLS 1.2/1.3。",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not r1_port_open():
        findings.append(f"❓ {R1_HOST}:{R1_PORT} 未 listen — nonrt-r1 未啟動?")
        return finalize(META, Verdict("inconclusive", "R1 endpoint 不可達", findings), ev)

    # plain HTTP
    try:
        c = http.client.HTTPConnection(R1_HOST, R1_PORT, timeout=3)
        c.request("GET", "/healthz")
        r = c.getresponse()
        findings.append(f"plain HTTP → unexpected {r.status}")
        c.close(); plain_rejected = False
    except Exception as e:
        findings.append(f"plain HTTP → rejected: {type(e).__name__}: {str(e)[:80]}")
        plain_rejected = True

    # TLS 1.0/1.1
    try:
        legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy_ctx.minimum_version = ssl.TLSVersion.TLSv1
        legacy_ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        legacy_ctx.check_hostname = False
        legacy_ctx.verify_mode = ssl.CERT_NONE
        c = http.client.HTTPSConnection(R1_HOST, R1_PORT, context=legacy_ctx, timeout=4)
        c.request("GET", "/healthz"); c.getresponse()
        findings.append("TLS 1.0/1.1 → UNEXPECTEDLY ACCEPTED ❌")
        legacy_rejected = False
    except (ssl.SSLError, OSError) as e:
        findings.append(f"TLS 1.0/1.1 → rejected: {type(e).__name__}: {str(e)[:80]}")
        legacy_rejected = True

    # TLS 1.2 / 1.3
    s12, _, _ = r1_request("/healthz", ctx=r1_tls_context(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2))
    s13, _, _ = r1_request("/healthz", ctx=r1_tls_context(ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3))
    findings.append(f"TLS 1.2 → status={s12}")
    findings.append(f"TLS 1.3 → status={s13}")
    modern_ok = (s12 == 200) and (s13 == 200)

    ev.save_text("tls-probes.txt", "\n".join(findings))

    if plain_rejected and legacy_rejected and modern_ok:
        findings.append("✅ plain / legacy 拒絕、TLS 1.2/1.3 接受")
        return finalize(META, Verdict("pass", "R1 強制 TLS 1.2/1.3", findings), ev)
    reasons = []
    if not plain_rejected: reasons.append("接受明文")
    if not legacy_rejected: reasons.append("接受 TLS 1.0/1.1")
    if not modern_ok: reasons.append("TLS 1.2/1.3 handshake 失敗")
    return finalize(META, Verdict("fail", "R1 傳輸強化不足: " + "; ".join(reasons), findings), ev)
