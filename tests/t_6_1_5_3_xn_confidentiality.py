"""6.1.5.3 — Xn 介面機密性保護.

3GPP TS 33.501 §9.4: Xn-C/Xn-U (inter-gNB) SHALL be protected by NDS/IP.
Verify by capturing on gNB1 and checking XnAP / GTP-U traffic for ESP.

UERANSIM does not natively initiate Xn handovers in sim; this test triggers
traffic best-effort by asking UE2 to re-register, then checks whether any
XnAP (SCTP port 38422) or gNB↔gNB GTP-U appears. If no Xn traffic is
observable, the test is inconclusive with an explanatory note.
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_esp, docker_restart, finalize, tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.5.3",
    "title": "Xn 介面機密性保護",
    "threat": "Xn 介面威脅 — 竊聽",
    "reference": "3GPP TS 33.501 §9.4",
    "phase": "P1",
    "description": "驗證 gNB↔gNB Xn-C/Xn-U 是否由 IPsec ESP 保護.",
    "method": "於 gNB1 抓包,觸發 UE2 重連,檢是否有 XnAP (38422) 與 ESP.",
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
        return finalize(META, Verdict("inconclusive", "未能取得 pcap", ["capture 失敗"]), ev)

    ev.copy(pcap, "xn.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])

    has_xnap = bool(re.search(r"\bxnap\b|port 38422", phs + summ, flags=re.IGNORECASE))
    if not has_xnap:
        findings.append("⚠️ 未偵測到 XnAP (SCTP 38422) 流量 — UERANSIM 目前未建立 Xn")
        findings.append("判定: inconclusive;若要真正測 Xn 需觸發 gNB 間 handover (P2 活動類)")
        return finalize(META, Verdict("inconclusive", "未建立 Xn 連線,無法測機密性", findings), ev)

    status, f2 = check_esp(phs, summ, label="Xn", cleartext_proto="xnap")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"Xn 機密性: {status}", findings), ev)
