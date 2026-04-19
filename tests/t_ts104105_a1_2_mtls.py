"""TS 104 105 A1.2 — A1 mTLS 強制 (雙向憑證認證).

A1 endpoint 必須驗證 client 憑證是否由信任 CA 簽發。

測試三種 client:
  - 無 client cert        → server 應在 TLS handshake 失敗
  - CA 不信任的 self-signed → handshake 失敗
  - lab CA 簽發之 client  → handshake 成功(後續 JWT 401 是預期)
"""
from __future__ import annotations

import http.client
import ssl

from tests.framework import (
    Evidence, Verdict, finalize,
    a1_port_open, a1_tls_context,
    A1_HOST, A1_PORT, A1_CA,
)

META = {
    "id": "104105.a1.2",
    "title": "A1 mTLS 強制",
    "threat": "A1 身分偽冒 / 未授權存取",
    "reference": "ETSI TS 104 105 / RFC 8446 §2",
    "phase": "P1",
    "description": "驗 A1 endpoint 拒絕無憑證或非信任 CA 簽發的 client。",
}


def _probe(ctx, label: str) -> tuple[bool, str]:
    """Return (tls_handshake_ok, detail)."""
    try:
        c = http.client.HTTPSConnection(A1_HOST, A1_PORT, context=ctx, timeout=4)
        c.request("GET", "/healthz")
        r = c.getresponse()
        body = r.read()[:100].decode("utf-8", errors="replace")
        c.close()
        return True, f"{label}: handshake ok status={r.status} body={body!r}"
    except ssl.SSLError as e:
        return False, f"{label}: TLS rejected: {type(e).__name__}: {str(e)[:120]}"
    except (ConnectionResetError, OSError) as e:
        return False, f"{label}: connection reset: {type(e).__name__}: {str(e)[:120]}"
    except Exception as e:
        return False, f"{label}: {type(e).__name__}: {str(e)[:120]}"


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not a1_port_open():
        findings.append(f"❓ {A1_HOST}:{A1_PORT} 未 listen")
        return finalize(META, Verdict("inconclusive", "A1 endpoint 不可達", findings), ev)

    # 1) No client cert
    ctx_no = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx_no.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx_no.load_verify_locations(str(A1_CA))
    ctx_no.check_hostname = False
    no_ok, no_detail = _probe(ctx_no, "no-client-cert")
    findings.append(no_detail)

    # 2) Untrusted self-signed client cert
    ctx_un = a1_tls_context(ssl.TLSVersion.TLSv1_2, untrusted_client=True)
    un_ok, un_detail = _probe(ctx_un, "untrusted-cert")
    findings.append(un_detail)

    # 3) Trusted (CA-signed) client cert
    ctx_ok = a1_tls_context(ssl.TLSVersion.TLSv1_2)
    tr_ok, tr_detail = _probe(ctx_ok, "trusted-cert")
    findings.append(tr_detail)

    ev.save_text("mtls-probes.txt", "\n".join(findings))

    if (not no_ok) and (not un_ok) and tr_ok:
        findings.append("✅ 無憑證/不信任憑證皆被 TLS 拒絕,信任憑證 handshake 成功")
        return finalize(META, Verdict("pass", "A1 mTLS 強制 OK", findings), ev)
    reasons = []
    if no_ok: reasons.append("接受無憑證 client")
    if un_ok: reasons.append("接受不信任憑證")
    if not tr_ok: reasons.append("信任憑證 handshake 卻失敗(設定錯誤)")
    return finalize(META, Verdict("fail", "mTLS 未正確強制: " + "; ".join(reasons), findings), ev)
