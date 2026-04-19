"""6.1.4.1 — Xn 交遞降階攻擊防護 (P2).

3GPP TS 33.501 §6.9.2.3: Xn handover 時 target gNB 接收來自 source gNB 的
UE Security Capabilities 與 Selected Security Algorithms. target gNB 應:
  - 從 UE capabilities 選擇最高優先順序演算法
  - 不得降階到 NEA0/NIA0 (除非 source 明確允許且 UE 支援)
  - 若 source-selected 與 target 不同,target 發 RRC Reconfig 通知

Lab 限制: UERANSIM 不支援 Xn HO 觸發,因此本測試採 config 靜態驗證:
  - AMF 的 ciphering/integrity_order 沒有 NEA0/NIA0 居前 (已在 6.1.3.1 驗)
  - UE (ue.yaml) 有啟用多個強演算法 (EA1/2/3, IA1/2/3) 可供 target gNB 選
  - 若未來有 Xn 能力,active 版需另外實作
"""
from __future__ import annotations

from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT

META = {
    "id": "6.1.4.1",
    "title": "Xn 交遞降階攻擊防護",
    "threat": "NR-Uu (Xn handover)",
    "reference": "3GPP TS 33.501 §6.9.2.3",
    "phase": "P2",
    "note": "UERANSIM 未實作 Xn HO;本測試僅做 static 先決條件驗證",
}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    amf = read_yaml(ROOT / "configs" / "open5gs" / "amf.yaml")
    sec = (amf.get("amf") or {}).get("security") or {}
    ciph = [str(x).upper() for x in sec.get("ciphering_order", [])]
    integ = [str(x).upper() for x in sec.get("integrity_order", [])]
    ev.save_json("amf_security.json", sec)

    # Check: NEA0/NIA0 must not be first in preference
    if ciph and ciph[0] == "NEA0":
        findings.append("❌ AMF ciphering_order 首位為 NEA0 — 潛在降階風險")
        status = "fail"
    else:
        findings.append(f"✅ AMF ciphering_order 無 NEA0 居前: {ciph}")
    if integ and integ[0] == "NIA0":
        findings.append("❌ AMF integrity_order 首位為 NIA0")
        status = "fail"
    else:
        findings.append(f"✅ AMF integrity_order 無 NIA0 居前: {integ}")

    # UE must support >=1 non-null algo so target gNB has choices
    for ue in ("ue.yaml", "ue2.yaml"):
        cfg = read_yaml(ROOT / "configs" / "ueransim" / ue)
        ciph_set = [k for k, v in (cfg.get("ciphering") or {}).items() if v and k != "EA0"]
        integ_set = [k for k, v in (cfg.get("integrity") or {}).items() if v and k != "IA0"]
        ev.save_json(f"{ue}_algos.json", {"ciphering": ciph_set, "integrity": integ_set})
        if not ciph_set:
            findings.append(f"❌ {ue} 未啟任何非 NEA0 加密演算法")
            status = "fail"
        if not integ_set:
            findings.append(f"❌ {ue} 未啟任何非 NIA0 完整性演算法")
            status = "fail"
        if ciph_set and integ_set:
            findings.append(f"✅ {ue} ciph={ciph_set} integ={integ_set}")

    findings.append("ℹ️ UERANSIM 不支援 Xn HO active 測試;實機 gNB 送測時可 active 驗")
    return finalize(META, Verdict(status, f"Xn 降階防護 (static): {status}", findings), ev)
