"""4g.6.1.5.1 — S1-MME 機密性保護 (NDS/IP).

TS 33.401 §11: S1-MME SHALL be protected by NDS/IP (IPsec ESP) between eNB
and MME unless physical security is guaranteed. Check for ESP presence.
"""
from __future__ import annotations
import re, time as _t
from tests.framework import (Capture, Evidence, Verdict, check_esp,
    docker_logs, docker_restart, finalize, tshark_decode, tshark_phs)

META = {"id": "4g.6.1.5.1", "title": "S1-MME 機密性保護",
        "threat": "S1-MME 竊聽", "reference": "TS 33.401 §11", "phase": "P1",
        "method": "MME 抓包,觸發 UE 重連,檢 ESP"}


def run():
    ev = Evidence(META["id"]); findings = []
    cap = Capture(container="epc-mme", bpf="").start()
    try:
        docker_restart("srsran-ue")
        end = _t.time() + 30
        while _t.time() < end:
            if re.search(r"Attach Complete|tun_srsue",
                         docker_logs("srsran-ue", since="60s", tail=300)):
                break
            _t.sleep(1)
        _t.sleep(2)
    finally:
        pcap = cap.stop()
    if not (pcap and pcap.exists() and pcap.stat().st_size > 64):
        return finalize(META, Verdict("inconclusive", "無 pcap", ["capture 失敗"]), ev)
    ev.copy(pcap, "s1mme.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])
    status, f2 = check_esp(phs, summ, label="S1-MME", cleartext_proto="s1ap")
    findings.extend(f2)
    return finalize(META, Verdict(status, f"S1-MME 機密性: {status}", findings), ev)
