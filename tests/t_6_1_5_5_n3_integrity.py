"""6.1.5.5 — N3 介面完整性保護. ESP 同時提供機密性+完整性,重用 6.1.5.2 的抓包邏輯。"""
from __future__ import annotations

import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_esp, finalize, tshark_decode, tshark_phs, _docker,
)

META = {
    "id": "6.1.5.5",
    "title": "N3 介面完整性保護",
    "threat": "N3 介面威脅 — 用戶通信期竄改",
    "reference": "3GPP TS 33.501 §9.3",
    "phase": "P1",
    "description": "驗 N3 GTP-U 是否由 IPsec ESP 提供完整性.",
    "method": "於 UPF 抓包,觸發 UE 發資料,檢 ESP.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    cap = Capture(container="o5gs-upf", bpf="").start()
    try:
        _docker("exec", "ueransim-ue", "timeout", "3", "ping", "-c", "3", "-W", "1", "-I", "uesimtun0", "8.8.8.8")
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists()):
        return finalize(META, Verdict("inconclusive", "無 pcap", ["capture 失敗"]), ev)
    ev.copy(pcap, "n3.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])
    status, f2 = check_esp(phs, summ, label="N3", cleartext_proto="gtp")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"N3 完整性: {status}", findings), ev)
