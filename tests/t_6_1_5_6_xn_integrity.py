"""6.1.5.6 — Xn 介面完整性保護. 同 6.1.5.3 邏輯."""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_esp, docker_restart, finalize, tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.5.6",
    "title": "Xn 介面完整性保護",
    "threat": "Xn 介面威脅 — 用戶通信期竄改",
    "reference": "3GPP TS 33.501 §9.4",
    "phase": "P1",
    "description": "驗 gNB↔gNB Xn 是否由 IPsec ESP 提供完整性.",
    "method": "於 gNB1 抓包,觸發 UE2 重連,檢 XnAP 與 ESP.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    cap = Capture(container="ueransim-gnb", bpf="").start()
    try:
        docker_restart("ueransim-ue2")
        _t.sleep(12)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists()):
        return finalize(META, Verdict("inconclusive", "無 pcap", ["capture 失敗"]), ev)
    ev.copy(pcap, "xn.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])

    has_xnap = bool(re.search(r"\bxnap\b|port 38422", phs + summ, flags=re.IGNORECASE))
    if not has_xnap:
        findings.append("⚠️ 未偵測到 XnAP (SCTP 38422) — UERANSIM 未建立 Xn")
        findings.append("判定: inconclusive;真測 Xn 需觸發 gNB 間 handover (P2)")
        return finalize(META, Verdict("inconclusive", "Xn 未建立", findings), ev)

    status, f2 = check_esp(phs, summ, label="Xn", cleartext_proto="xnap")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"Xn 完整性: {status}", findings), ev)
