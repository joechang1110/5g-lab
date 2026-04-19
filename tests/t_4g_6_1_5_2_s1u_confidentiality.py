"""4g.6.1.5.2 — S1-U 機密性保護. TS 33.401 §12. ESP 檢查 on SGW-U."""
from __future__ import annotations
import time as _t
from tests.framework import (Capture, Evidence, Verdict, check_esp,
    finalize, tshark_decode, tshark_phs, _docker)

META = {"id": "4g.6.1.5.2", "title": "S1-U 機密性保護",
        "threat": "S1-U 竊聽", "reference": "TS 33.401 §12", "phase": "P1",
        "method": "SGW-U 抓包,觸發 UE 發 GTP-U 流量,檢 ESP"}


def run():
    ev = Evidence(META["id"]); findings = []
    cap = Capture(container="epc-sgwu", bpf="").start()
    try:
        _docker("exec", "srsran-ue", "timeout", "3", "ping", "-c", "2", "-W", "1", "-I", "tun_srsue", "8.8.8.8")
        _t.sleep(3)
    finally:
        pcap = cap.stop()
    if not (pcap and pcap.exists() and pcap.stat().st_size > 64):
        return finalize(META, Verdict("inconclusive", "無 pcap", ["capture 失敗"]), ev)
    ev.copy(pcap, "s1u.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])
    status, f2 = check_esp(phs, summ, label="S1-U", cleartext_proto="gtp")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"S1-U 機密性: {status}", findings), ev)
