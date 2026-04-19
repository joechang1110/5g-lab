"""6.1.3.1 — gNB 存取層加密/完整性演算法優先順序.

3GPP TS 33.501 §6.7.3: 網路端 AS 演算法偏好清單應以 **較強的演算法優先**。
在本 lab,UERANSIM gNB 會從 AMF 指示的金鑰下,由 UE 在 UE Security
Capability 與 AS SMC 中選擇演算法。AMF 的 security.integrity_order /
ciphering_order 即為序列優先順序。

驗證:
  - NEA0 / NIA0 必須排在最後(或不存在)
  - 推薦依序為 NEA2 → NEA1 → NEA3 (AES-CTR 最常見),NIA2 → NIA1 → NIA3
  - UE 側 (UERANSIM ue.yaml) 應同時開啟至少一個非 NEA0 的演算法
"""
from __future__ import annotations

from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT

META = {
    "id": "6.1.3.1",
    "title": "gNB 存取層加密/完整性演算法優先順序",
    "threat": "不良金鑰產生",
    "reference": "3GPP TS 33.501 §6.7.3",
    "phase": "P1",
    "description": "檢查 AMF 與 UE 的 AS 加密/完整性演算法優先順序是否合規.",
    "method": "讀取 configs/open5gs/amf.yaml 與 configs/ueransim/ue.yaml,比對 NEA0/NIA0 位置.",
}


def _preference_verdict(order: list[str], null_name: str) -> tuple[bool, str]:
    """Return (pass, msg). Rules:
    - no list → inconclusive (treated as fail for conservative compliance)
    - list only contains null → fail (no strong option available)
    - null present but last AND at least one non-null before it → pass
    - null present but not last → fail (prefers weakest)
    - null absent → pass
    """
    if not order:
        return False, f"未設定順序 (預設可能為 {null_name} 居前)"
    normalized = [str(x).upper() for x in order]
    non_null = [a for a in normalized if a != null_name]
    if not non_null:
        return False, f"清單僅含 {null_name},無強演算法可選 (順序: {normalized})"
    if null_name not in normalized:
        return True, f"{null_name} 不在清單 → 合規 (順序: {normalized})"
    idx = normalized.index(null_name)
    if idx == len(normalized) - 1:
        return True, f"{null_name} 位於最後 → 合規 (順序: {normalized})"
    return False, f"{null_name} 位於 index={idx},應在最後 (順序: {normalized})"


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    status = "pass"

    amf = read_yaml(ROOT / "configs" / "open5gs" / "amf.yaml")
    sec = (amf.get("amf") or {}).get("security") or {}
    integ_order = sec.get("integrity_order", [])
    ciph_order = sec.get("ciphering_order", [])
    ev.save_json("amf_security.json", {"integrity_order": integ_order, "ciphering_order": ciph_order})

    ok1, msg1 = _preference_verdict(integ_order, "NIA0")
    ok2, msg2 = _preference_verdict(ciph_order, "NEA0")
    findings.append(f"{'✅' if ok1 else '❌'} AMF integrity_order: {msg1}")
    findings.append(f"{'✅' if ok2 else '❌'} AMF ciphering_order: {msg2}")
    if not (ok1 and ok2):
        status = "fail"

    for ue_file in ["ue.yaml", "ue2.yaml"]:
        ue_cfg = read_yaml(ROOT / "configs" / "ueransim" / ue_file)
        ev.save_json(f"{ue_file}_algos.json", {
            "integrity": ue_cfg.get("integrity"),
            "ciphering": ue_cfg.get("ciphering"),
        })
        ciph = ue_cfg.get("ciphering", {}) or {}
        integ = ue_cfg.get("integrity", {}) or {}
        non_null_ciph = [k for k, v in ciph.items() if v and k != "EA0"]
        non_null_integ = [k for k, v in integ.items() if v and k != "IA0"]
        findings.append(f"UE {ue_file}: ciphering 啟用 {non_null_ciph or '(無)'}, integrity 啟用 {non_null_integ or '(無)'}")
        if not non_null_ciph:
            findings.append(f"❌ UE {ue_file} 未啟用任何非 NEA0 加密 → 違規")
            status = "fail"
        if not non_null_integ:
            findings.append(f"❌ UE {ue_file} 未啟用任何非 NIA0 完整性 → 違規")
            status = "fail"

    violations = sum(1 for f in findings if f.startswith("❌"))
    summary = ("AMF 偏好序與 UE 演算法皆合規" if status == "pass"
               else f"發現 {violations} 項違規 (見 findings)")
    return finalize(META, Verdict(status=status, summary=summary, findings=findings), ev)
