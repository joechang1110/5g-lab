"""TS 104 105 E2.2 — E2 介面授權控管(spec 持續演進中).

O-RAN WG11 對 E2 介面的「應用層授權」(xApp → E2 Node 之 RAN function
存取控制)仍在 2024–2025 年草案階段,尚無強制 interoperable 規範。常見方向:
  - E2 Node 側以 RAN function ID / service model (SM) 白名單
  - RIC 側以 xApp 身份對 E2 SUBSCRIPTION 做 RBAC
  - 潛在引入 token-based 授權 (類似 A1/R1 的 OAuth)

本測試為「存在性/可觀察性」檢查:
  - endpoint 是否存在 (DTLS handshake 成功代表有可供授權判定的 peer)
  - peer identity 是否可辨識 (cert CN / SPIFFE ID 等)

判定:當前規範未定前,本項回報 inconclusive 並在 finding 標記需要手動判斷。
"""
from __future__ import annotations

import re

from tests.framework import (
    Evidence, Verdict, finalize,
    e2_dtls_handshake, e2_port_open,
)

META = {
    "id": "104105.e2.2",
    "title": "E2 介面授權控管 (spec 演進中)",
    "threat": "E2 未授權 xApp 存取 RAN function",
    "reference": "ETSI TS 104 105 / O-RAN WG11 (evolving)",
    "phase": "P1",
    "description": "觀察 E2 endpoint 是否提供可用於授權判定的 peer 識別資訊。",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not e2_port_open():
        findings.append("❓ ric-e2dtls 未 running")
        return finalize(META, Verdict("inconclusive", "E2 endpoint 不可達", findings), ev)

    ok, out = e2_dtls_handshake()
    ev.save_text("dtls-handshake.txt", out)
    if not ok:
        findings.append("❌ DTLS handshake 失敗 — 無法取得 peer 識別")
        return finalize(META, Verdict("inconclusive",
                                      "無法觀察 peer 身份 (handshake 失敗)", findings), ev)

    cn_match = re.search(r"subject=.*?CN\s*=\s*([^\s,]+)", out)
    cn = cn_match.group(1) if cn_match else "(not extracted)"
    findings.append(f"觀察到 server peer CN = {cn}")
    findings.append("DTLS handshake 成功 → 具備 cert-based peer identity,可作為授權判定的基礎")

    findings.append(
        "ℹ️ O-RAN WG11 對 E2 應用層授權 (xApp → RAN function / SM 存取控制) "
        "在 2024–2025 仍為草案;尚未強制 interoperable 規範。常見實作方向:"
    )
    findings.append("  - E2 Node 端做 RAN function ID / SM 白名單")
    findings.append("  - RIC 端對 xApp SUBSCRIPTION 做 RBAC")
    findings.append("  - 引入類 OAuth 2.0 的 token-based 授權 (與 A1/R1 對齊)")
    findings.append("⚠️ 規範未定前,本項建議列為 inconclusive,由稽核人員依供應商實作手動認列。")

    return finalize(META, Verdict("inconclusive",
                                  "E2 應用層授權規範演進中;僅驗 peer 可識別", findings), ev)
