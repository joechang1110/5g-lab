"""6.1.3.3 — gNB 金鑰更新: DRB 識別碼重用 (P2).

3GPP TS 33.501 §6.7: 同 K_gNB 底下的 DRB ID 不得在 PDCP COUNT 重設後重用.
實務上當 UE 建立新 PDU session,gNB 會配給 DRB ID;若 UE 反覆建立/釋放
同一 DNN,DRB ID 可能循環使用,此時 gNB 必須換 K_gNB 或 intra-cell HO.

Method: 連續兩次觸發 UE re-register,解兩次 PDU Session Resource Setup
Request 的 DRB ID + UE 收到的 5G-GUTI. 預期:
  - 若兩次 DRB ID 相同 且 key 沒變 → ❌ (違規)
  - 若 DRB ID 不同 或 每次 re-register 產生新 K_gNB → ✅
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, docker_restart, finalize, tshark_decode,
)

META = {
    "id": "6.1.3.3",
    "title": "gNB 金鑰更新: DRB 識別碼重用",
    "threat": "不良金鑰管理",
    "reference": "3GPP TS 33.501 §6.7",
    "phase": "P2",
}


def _one_registration_cycle(ev, tag):
    """Restart UE, capture NGAP, extract DRB IDs + 5G-GUTI. Save to evidence."""
    cap = Capture(container="o5gs-amf", bpf="sctp port 38412").start()
    try:
        docker_restart("ueransim-ue")
        _t.sleep(3)
        end = _t.time() + 30
        while _t.time() < end:
            if re.search(r"PDU Session establishment is successful",
                         docker_logs("ueransim-ue", since="5s", tail=200)):
                break
            _t.sleep(1)
        _t.sleep(3)
    finally:
        pcap = cap.stop()
    if not (pcap and pcap.exists() and pcap.stat().st_size > 64):
        return None, None, None
    ev.copy(pcap, f"{tag}.pcap")
    decoded = tshark_decode(pcap, full=True, protocols=["ngap", "nas-5gs"])
    ev.save_text(f"{tag}-ngap-full.txt", decoded[:200_000])
    drb_ids = re.findall(r"DRB-Identity[^\n]*?(\d+)", decoded)
    guti = re.findall(r"5G-GUTI[^\n]*?(0x[0-9a-fA-F]+)", decoded)
    keys_hint = len(re.findall(r"NG-RAN UE Security Capabilities|UE Security Capabilities", decoded))
    return drb_ids, guti, keys_hint


def run():
    ev = Evidence(META["id"])
    findings = []
    status = "pass"

    # First cycle
    drb1, guti1, caps1 = _one_registration_cycle(ev, "cycle1")
    findings.append(f"cycle1: DRB IDs={drb1}, 5G-GUTI={guti1}, security-cap mentions={caps1}")
    if drb1 is None:
        return finalize(META, Verdict("inconclusive", "cycle1 pcap 失敗", findings), ev)

    _t.sleep(4)

    # Second cycle
    drb2, guti2, caps2 = _one_registration_cycle(ev, "cycle2")
    findings.append(f"cycle2: DRB IDs={drb2}, 5G-GUTI={guti2}, security-cap mentions={caps2}")
    if drb2 is None:
        return finalize(META, Verdict("inconclusive", "cycle2 pcap 失敗", findings), ev)

    # Decision
    if drb1 and drb2:
        if drb1 == drb2 and guti1 == guti2:
            findings.append(f"❌ 兩次 re-register 的 DRB ID 與 GUTI 完全相同 ({drb1}) — 可能沒觸發 key refresh")
            status = "fail"
        elif drb1 == drb2:
            findings.append(f"⚠️ DRB ID 相同 ({drb1}) 但 5G-GUTI 不同 — 每 registration 會拿新 K_gNB 所以合規")
        else:
            findings.append(f"✅ 兩次 DRB ID 不同 ({drb1} vs {drb2}) — 合規")
    else:
        findings.append("⚠️ 未能解出 DRB ID,可能 NGAP dissector 欄位名稱變化,手動驗證 pcap")
        status = "inconclusive"

    return finalize(META, Verdict(status, f"DRB ID reuse: {status}", findings), ev)
