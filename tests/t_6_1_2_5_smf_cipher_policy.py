"""6.1.2.5 — 基於 SMF 傳送的安全策略對用戶平面資料進行加密.

3GPP TS 33.501 §6.6.1 + TS 29.502: SMF 應為每個 DNN/S-NSSAI 組合設定
Security Indication(up_security.upConfidentiality)。缺省時 gNB 行為
未定義,實務上常為 NOT_NEEDED → 違反 TAICS §6.1.2.5。

Method: 讀 configs/open5gs/smf.yaml,找 info[].s_nssai[].dnn[].security_indication
或 up_security 欄位。
"""
from __future__ import annotations

import json

from tests.framework import Evidence, Verdict, finalize, read_yaml, ROOT

META = {
    "id": "6.1.2.5",
    "title": "SMF 用戶平面加密策略",
    "threat": "NR-Uu 介面威脅 — 竊聽",
    "reference": "3GPP TS 33.501 §6.6.1, TS 29.502",
    "phase": "P1",
    "description": "驗 SMF 是否為每 DNN/S-NSSAI 設定 up confidentiality REQUIRED/PREFERRED.",
    "method": "靜態檢查 configs/open5gs/smf.yaml.",
}


def _find_sec(node, key_hints=("confidentiality", "upConfidentiality", "up_confidentiality")):
    """Walk nested dict/list, return list of (path, value) tuples for matching keys."""
    hits = []
    def walk(n, path):
        if isinstance(n, dict):
            for k, v in n.items():
                p = path + "." + str(k)
                if any(h.lower() in str(k).lower() for h in key_hints):
                    hits.append((p, v))
                walk(v, p)
        elif isinstance(n, list):
            for i, v in enumerate(n):
                walk(v, path + f"[{i}]")
    walk(node, "")
    return hits


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    cfg = read_yaml(ROOT / "configs" / "open5gs" / "smf.yaml")
    ev.save_json("smf.yaml.parsed.json", cfg)

    # Open5GS accepts security_indication at the top level (smf.security_indication)
    # or optionally per-DNN. Both are valid per schema.
    hits = _find_sec(cfg, key_hints=("confidentiality_protection_indication", "upConfidentiality"))
    ev.save_json("security_indication.json", hits)
    if not hits:
        findings.append("❌ smf.yaml 無 confidentiality_protection_indication 設定 → 預設不啟用 UP 加密")
        status = "fail"
    else:
        vals = [str(v).lower() for _, v in hits]
        findings.append(f"找到設定: {hits}")
        if any(v in ("required", "preferred") for v in vals):
            findings.append(f"✅ confidentiality_protection_indication = {vals}")
            status = "pass"
        else:
            findings.append(f"❌ 設定為 not-needed (值: {vals})")
            status = "fail"

    return finalize(META, Verdict(status, f"SMF up-cipher policy: {status}", findings), ev)
