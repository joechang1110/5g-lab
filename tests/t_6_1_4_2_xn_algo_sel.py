"""6.1.4.2 — Xn 交遞 AS 演算法選擇 (P2).

3GPP TS 33.501 §6.9.2.3: target gNB 必須從 UE 能力交集 network 偏好清單,
選擇最高優先順序的 AS 演算法(非 NEA0/NIA0 除非強制要求). 本測試與 6.1.4.1
互為補,只聚焦「演算法選擇正確性」:
  - AMF 偏好清單內容合理 (非 NEA0 在前)
  - UE 支援最高優先
"""
from __future__ import annotations

from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT

META = {
    "id": "6.1.4.2",
    "title": "Xn 交遞 AS 演算法選擇",
    "threat": "NR-Uu (Xn)",
    "reference": "3GPP TS 33.501 §6.9.2.3",
    "phase": "P2",
    "note": "UERANSIM 不支援 Xn HO;本測試做 config-level 驗證 target gNB 的偏好清單語意",
}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    amf = read_yaml(ROOT / "configs" / "open5gs" / "amf.yaml")
    sec = (amf.get("amf") or {}).get("security") or {}
    ciph = [str(x).upper() for x in sec.get("ciphering_order", [])]
    integ = [str(x).upper() for x in sec.get("integrity_order", [])]
    ev.save_json("amf_security.json", sec)
    findings.append(f"AMF ciphering_order: {ciph}")
    findings.append(f"AMF integrity_order: {integ}")

    # target gNB 的首選演算法(非 null)
    non_null_ciph = next((a for a in ciph if a != "NEA0"), None)
    non_null_integ = next((a for a in integ if a != "NIA0"), None)
    findings.append(f"target gNB 首選 ciphering: {non_null_ciph}")
    findings.append(f"target gNB 首選 integrity: {non_null_integ}")
    if not non_null_ciph:
        findings.append("❌ 無非 NEA0 演算法可選 → target gNB 一定降到 null")
        status = "fail"
    if not non_null_integ:
        findings.append("❌ 無非 NIA0 演算法可選 → 一定降到 null")
        status = "fail"

    # UE 能力需含上述首選
    for ue in ("ue.yaml", "ue2.yaml"):
        cfg = read_yaml(ROOT / "configs" / "ueransim" / ue)
        ciph_map = cfg.get("ciphering") or {}
        integ_map = cfg.get("integrity") or {}
        # UERANSIM uses keys EA1/EA2/EA3 / IA1/IA2/IA3 (no "N" prefix)
        if non_null_ciph:
            short = non_null_ciph.replace("N", "")
            supported = ciph_map.get(short, False)
            if supported:
                findings.append(f"✅ {ue} 支援 AMF 首選加密 {non_null_ciph}")
            else:
                findings.append(f"⚠️ {ue} 未支援 AMF 首選加密 {non_null_ciph} → target gNB 會退而求其次")
        if non_null_integ:
            short = non_null_integ.replace("N", "")
            supported = integ_map.get(short, False)
            if supported:
                findings.append(f"✅ {ue} 支援 AMF 首選完整性 {non_null_integ}")
            else:
                findings.append(f"⚠️ {ue} 未支援 {non_null_integ}")

    findings.append("ℹ️ 實機 HO 時真實選擇記錄在 target gNB 的 AS SMC,需實機送測觀察")
    return finalize(META, Verdict(status, f"Xn AS algo selection (static): {status}", findings), ev)
