"""4g.6.1.3.1 — MME AS 加密/完整性演算法優先順序.

3GPP TS 33.401 §5.1.3: AS 演算法偏好清單應以 EIA2/EEA2 居先;EIA0/EEA0 僅
作為最後備援(通常只給緊急服務)。本測試純靠靜態 config 檢查。
"""
from __future__ import annotations
from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT

META = {"id": "4g.6.1.3.1", "title": "MME AS 加密/完整性演算法優先順序",
        "threat": "不良金鑰產生", "reference": "TS 33.401 §5.1.3", "phase": "P1",
        "method": "讀 configs/epc/mme.yaml,檢 EIA0/EEA0 是否在最後(或不存在)"}


def _verdict(order, null):
    if not order: return False, f"未設定順序 (預設可能 {null} 居前)"
    n = [str(x).upper() for x in order]
    non = [a for a in n if a != null]
    if not non: return False, f"僅含 {null}"
    if null not in n: return True, f"{null} 不在清單 → 合規 ({n})"
    return (n[-1] == null,
            (f"{null} 位於最後 → 合規 ({n})" if n[-1] == null else f"{null} 在 index={n.index(null)}"))


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    sec = (read_yaml(ROOT / "configs" / "epc" / "mme.yaml").get("mme") or {}).get("security") or {}
    integ = sec.get("integrity_order", [])
    ciph = sec.get("ciphering_order", [])
    ev.save_json("mme_security.json", sec)

    ok1, m1 = _verdict(integ, "EIA0")
    ok2, m2 = _verdict(ciph, "EEA0")
    findings.append(f"{'✅' if ok1 else '❌'} integrity_order: {m1}")
    findings.append(f"{'✅' if ok2 else '❌'} ciphering_order: {m2}")
    if not (ok1 and ok2): status = "fail"

    summary = "MME 偏好序合規" if status == "pass" else "MME 偏好序違規"
    return finalize(META, Verdict(status, summary, findings), ev)
