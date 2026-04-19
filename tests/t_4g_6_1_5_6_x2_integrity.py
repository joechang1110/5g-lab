"""4g.6.1.5.6 — X2 完整性保護. 邏輯同 6.1.5.3。"""
from __future__ import annotations
import re, time as _t
from tests.framework import (Capture, Evidence, Verdict, check_esp,
    docker_restart, finalize, tshark_decode, tshark_phs)

META = {"id": "4g.6.1.5.6", "title": "X2 完整性保護",
        "threat": "X2 竄改", "reference": "TS 33.401 §11", "phase": "P1",
        "method": "eNB1 抓包,檢 X2AP 是否受 ESP 保護"}


def run():
    ev = Evidence(META["id"]); findings = []
    cap = Capture(container="srsran-enb", bpf="").start()
    try:
        docker_restart("srsran-enb2")
        _t.sleep(15)
    finally:
        pcap = cap.stop()
    if not (pcap and pcap.exists() and pcap.stat().st_size > 64):
        return finalize(META, Verdict("inconclusive", "無 pcap", ["capture 失敗"]), ev)
    ev.copy(pcap, "x2.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])
    has_x2 = bool(re.search(r"\bx2ap\b|port 36422", phs + summ, flags=re.IGNORECASE))
    if not has_x2:
        findings.append("⚠️ 未見 X2AP — srsRAN 未建立 X2;判定 inconclusive")
        return finalize(META, Verdict("inconclusive", "X2 未建立", findings), ev)
    status, f2 = check_esp(phs, summ, label="X2", cleartext_proto="x2ap")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"X2 完整性: {status}", findings), ev)
