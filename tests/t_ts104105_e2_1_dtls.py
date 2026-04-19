"""TS 104 105 E2.1 — E2 介面 DTLS (SCTP+DTLS 的 lab 替代).

O-RAN WG11 E2 allow 兩種傳輸層保護:
  - SCTP + DTLS (RFC 6083) — 本測試驗之
  - SCTP + IPsec (NDS/IP)  — 參見 6.1.5.x 系列(ESP 觀察)

Lab 限制:Python 3.12 的 stdlib ssl 無 DTLS client,故以 `openssl s_client
-dtls1_2` subprocess 驗 handshake;並以 DTLS over UDP 模擬 SCTP+DTLS 的
安全性屬性(handshake 成功、server 身份驗證、拒絕明文)。

Pass 條件:
  - 能以 trusted CA 驗證 server 並完成 DTLS 1.2 handshake
  - 純明文 UDP payload 不會被 server 以應用層資料回覆
"""
from __future__ import annotations

from tests.framework import (
    Evidence, Verdict, finalize,
    e2_dtls_handshake, e2_plain_udp_probe, e2_port_open,
    E2_HOST, E2_DTLS_PORT,
)

META = {
    "id": "104105.e2.1",
    "title": "E2 介面 DTLS / IPsec 傳輸保護",
    "threat": "E2 信令竊聽/竄改",
    "reference": "ETSI TS 104 105 / RFC 6083",
    "phase": "P1",
    "description": "驗 RIC ↔ E2 Node 之 E2AP 信令以 DTLS/IPsec 保護(lab 用 DTLS-over-UDP 替代)。",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not e2_port_open():
        findings.append("❓ ric-e2dtls 未 running")
        return finalize(META, Verdict("inconclusive", "E2 DTLS endpoint 不可達", findings), ev)

    ok, out = e2_dtls_handshake()
    ev.save_text("dtls-handshake.txt", out)
    findings.append(f"DTLS 1.2 handshake: {'ok' if ok else 'failed'}")
    findings.append(f"  {out.splitlines()[0] if out else ''}")

    rejected, detail = e2_plain_udp_probe()
    findings.append(f"plain UDP probe: {'rejected' if rejected else 'echoed'} — {detail}")

    findings.append(
        "ℹ️ 注意:本 lab 使用 DTLS-over-UDP 模擬 SCTP+DTLS(Python stdlib 不支援 DTLS-over-SCTP)。"
        "生產環境應為 RFC 6083 的 SCTP+DTLS 或以 IPsec (NDS/IP) 保護 SCTP。"
    )

    if ok and rejected:
        return finalize(META, Verdict("pass", "E2 DTLS 1.2 handshake + 拒絕明文", findings), ev)
    reasons = []
    if not ok: reasons.append("DTLS handshake 失敗")
    if not rejected: reasons.append("明文 UDP 被接受")
    return finalize(META, Verdict("fail", "E2 傳輸保護驗證失敗: " + "; ".join(reasons), findings), ev)
