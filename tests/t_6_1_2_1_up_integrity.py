"""6.1.2.1 — UE/gNB 用戶平面完整性保護.

3GPP TS 33.501 §6.6.1: UP integrity between UE and gNB is activated per-DRB
based on Security Indication sent by SMF to gNB via N2 PDU Session Resource
Setup. The Indication carries `integrityProtectionIndication` with values:
REQUIRED / PREFERRED / NOT_NEEDED.

Method: capture N2 during PDU session establishment, decode NGAP, look for
'Integrity Protection Indication' IE value.
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, docker_restart, finalize, tshark_decode,
)

META = {
    "id": "6.1.2.1",
    "title": "UE/gNB 用戶平面完整性保護",
    "threat": "NR-Uu 介面威脅 — 用戶通信期竄改",
    "reference": "3GPP TS 33.501 §6.6.1",
    "phase": "P1",
    "description": "檢 PDU Session Resource Setup 的 Integrity Protection Indication.",
    "method": "抓 N2 NGAP,解 PDU Session Resource Setup Request 中 integrityProtectionIndication.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    cap = Capture(container="o5gs-amf", bpf="sctp port 38412").start()
    try:
        docker_restart("ueransim-ue")
        # Give UE a moment to fully go down + start; then only look at recent logs
        _t.sleep(3)
        end = _t.time() + 45
        while _t.time() < end:
            if re.search(r"PDU Session establishment is successful",
                         docker_logs("ueransim-ue", since="5s", tail=200)):
                break
            _t.sleep(1)
        _t.sleep(3)  # drain trailing NGAP PDUs (PDU Setup Request happens very close to log line)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists()):
        return finalize(META, Verdict("inconclusive", "未能取得 pcap", ["capture 失敗"]), ev)

    ev.copy(pcap, "n2.pcap")
    decoded = tshark_decode(pcap, full=True, protocols=["ngap", "nas-5gs"])
    ev.save_text("tshark-ngap-full.txt", decoded)

    has_pdu_setup = bool(re.search(r"PDUSessionResourceSetupRequest", decoded))
    if not has_pdu_setup:
        findings.append("⚠️ 未擷取到 PDUSessionResourceSetupRequest — capture 視窗可能漏")
        return finalize(META, Verdict("inconclusive", "未見 PDU session setup", findings), ev)

    # Look for the IE and its value
    ind_values = re.findall(r"integrityProtectionIndication[^\n]*?(required|preferred|not-needed|not_needed)",
                            decoded, flags=re.IGNORECASE)
    if ind_values:
        lowered = [v.lower().replace("_", "-") for v in ind_values]
        findings.append(f"Integrity Protection Indication 出現值: {lowered}")
        if any(v in ("required", "preferred") for v in lowered):
            status = "pass"
            findings.append("✅ 至少一項 PDU session 要求/偏好 UP 完整性")
        else:
            status = "fail"
            findings.append("❌ 所有 indication 皆為 not-needed → gNB 可略過 UP integrity")
    else:
        # PDU Session Resource Setup 有,但沒帶 SecurityIndication IE (id=138)
        # 等同於 SMF 未指示 gNB 啟用 UP 安全 → 違規
        findings.append("❌ PDUSessionResourceSetupRequest 未包含 SecurityIndication IE (id=138)")
        findings.append("Open5GS 2.7.5 未實作傳送 SecurityIndication → gNB 預設不啟用 UP integrity")
        findings.append("違反 TS 33.501 §6.6.1 — SMF 應指示 UP 安全需求")
        status = "fail"

    summary = f"indication 狀態: {status}"
    return finalize(META, Verdict(status, summary, findings), ev)
