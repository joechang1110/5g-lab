"""6.1.5.4 — N2 介面完整性保護.
IPsec ESP 同時提供機密性與完整性;若 ESP 存在即 pass,否則 fail。
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_esp, docker_logs, docker_restart, finalize, tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.5.4",
    "title": "N2 介面完整性保護",
    "threat": "N2 介面威脅 — 用戶通信期竄改",
    "reference": "3GPP TS 33.501 §9.2",
    "phase": "P1",
    "description": "驗 N2 SCTP 是否由 IPsec ESP 提供完整性.",
    "method": "於 AMF 抓全部流量,觸發 UE 重連,檢 ESP.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    cap = Capture(container="o5gs-amf", bpf="").start()
    try:
        docker_restart("ueransim-ue")
        end = _t.time() + 30
        while _t.time() < end:
            if re.search(r"Initial Registration is successful",
                         docker_logs("ueransim-ue", since="60s", tail=300)):
                break
            _t.sleep(1)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists()):
        return finalize(META, Verdict("inconclusive", "無 pcap", ["capture 失敗"]), ev)
    ev.copy(pcap, "n2.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])
    status, f2 = check_esp(phs, summ, label="N2", cleartext_proto="ngap")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"N2 完整性: {status}", findings), ev)
