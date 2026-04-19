"""4g.6.1.5.3 — X2 機密性保護. TS 33.401 §11.

X2 (eNB↔eNB) 走 SCTP 36422 (X2AP). 本 lab 的 srsRAN 未主動建立 X2;若
沒有 X2 流量,回 inconclusive。
"""
from __future__ import annotations
import re, time as _t
from tests.framework import (Capture, Evidence, Verdict, check_esp,
    docker_restart, finalize, tshark_decode, tshark_phs)

META = {"id": "4g.6.1.5.3", "title": "X2 機密性保護",
        "threat": "X2 竊聽", "reference": "TS 33.401 §11", "phase": "P1",
        "method": "eNB1 抓包,檢 X2AP (SCTP 36422) 是否受 ESP 保護"}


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
        findings.append("⚠️ 未見 X2AP 流量 — srsRAN 未建立 X2")
        findings.append("判定 inconclusive;真測 X2 需實機 eNB 或 enable X2 in srsenb")
        return finalize(META, Verdict("inconclusive", "X2 未建立", findings), ev)
    status, f2 = check_esp(phs, summ, label="X2", cleartext_proto="x2ap")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"X2 機密性: {status}", findings), ev)
