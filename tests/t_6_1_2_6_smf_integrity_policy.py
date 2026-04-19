"""6.1.2.6 — 基於 SMF 傳送的安全策略對用戶平面資料進行完整性保護.
同 6.1.2.5 結構,換檢查 integrity 相關欄位.
"""
from __future__ import annotations

from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT
from tests.t_6_1_2_5_smf_cipher_policy import _find_sec

META = {
    "id": "6.1.2.6",
    "title": "SMF 用戶平面完整性策略",
    "threat": "NR-Uu 介面威脅 — 用戶通信期竄改",
    "reference": "3GPP TS 33.501 §6.6.1, TS 29.502",
    "phase": "P1",
    "description": "驗 SMF 是否為每 DNN/S-NSSAI 設定 up integrity REQUIRED/PREFERRED.",
    "method": "靜態檢查 configs/open5gs/smf.yaml.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    cfg = read_yaml(ROOT / "configs" / "open5gs" / "smf.yaml")
    ev.save_json("smf.yaml.parsed.json", cfg)

    hits = _find_sec(cfg, key_hints=("integrity_protection_indication", "upIntegrity"))
    ev.save_json("security_indication.json", hits)
    if not hits:
        findings.append("❌ smf.yaml 無 integrity_protection_indication 設定 → 預設不啟用 UP 完整性")
        status = "fail"
    else:
        vals = [str(v).lower() for _, v in hits if "maximum" not in str(_).lower()]
        findings.append(f"找到設定: {hits}")
        indication_vals = [v for v in vals if v in ("required", "preferred", "not-needed", "not_needed")]
        if any(v in ("required", "preferred") for v in indication_vals):
            findings.append(f"✅ integrity_protection_indication = {indication_vals}")
            status = "pass"
        else:
            findings.append(f"❌ indication 為 not-needed 或缺失 (值: {indication_vals})")
            status = "fail"

    return finalize(META, Verdict(status, f"SMF up-integrity policy: {status}", findings), ev)
