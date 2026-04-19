"""6.1.3.2 — gNB 金鑰更新: PDCP 計數環繞 (NA for lab).

3GPP TS 33.501 §6.7.3.0: PDCP COUNT (SN + HFN) 環繞前,gNB 必須觸發金鑰
重新協商 (intra-cell handover 或 RRC Connection Re-establishment).

為達到 32-bit COUNT 環繞需要約 2^32 = 4.29e9 個封包,lab 環境不實際.

本測試僅回報 static 條件:PDCP 加密啟用 → PDCP COUNT 存在 → key refresh
依 3GPP 原碼路徑 enforce. 真實環壓測需要高速流量長時間打.
"""
from __future__ import annotations

from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT

META = {
    "id": "6.1.3.2",
    "title": "gNB 金鑰更新: PDCP 計數環繞",
    "threat": "不良金鑰管理",
    "reference": "3GPP TS 33.501 §6.7.3",
    "phase": "P2",
    "note": "lab 不實際(需 >4.29e9 封包);僅做 config 前提驗證",
}


def run():
    ev = Evidence(META["id"]); findings = []
    smf = read_yaml(ROOT / "configs" / "open5gs" / "smf.yaml")
    sec = (smf.get("smf") or {}).get("security_indication") or {}
    cpi = str(sec.get("confidentiality_protection_indication", "")).lower()
    ipi = str(sec.get("integrity_protection_indication", "")).lower()
    findings.append(f"UP confidentiality: {cpi}  |  UP integrity: {ipi}")
    pdcp_active = cpi in ("required", "preferred") or ipi in ("required", "preferred")
    if pdcp_active:
        findings.append("✅ PDCP 加/解密啟用 → PDCP COUNT 存在 → 環繞前 3GPP 要求觸發 key refresh")
        status = "inconclusive"
        summary = "PDCP 啟用;環繞實際測試需 >4.29e9 封包,lab 不做"
    else:
        findings.append("⚠️ PDCP 未啟用 → 無 COUNT,無環繞議題")
        status = "inconclusive"
        summary = "PDCP 未啟用 — 本測試不適用"
    findings.append("ℹ️ 要驗證 rollover 必須連續發送 >4.29e9 PDCP PDU,本 lab 不實際做")
    return finalize(META, Verdict(status, summary, findings), ev)
