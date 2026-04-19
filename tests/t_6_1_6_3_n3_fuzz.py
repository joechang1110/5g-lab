"""6.1.6.3 — N3 介面模糊測試 (P3).

3GPP TS 33.501 §9.3 + UPF robustness: UPF 的 N3 UDP:2152 應抗隨機畸形
GTP-U/任意 bytes,不 crash、不轉送到 ogstun。

Scope: 200 packets 的 UDP fuzz。判定:UPF 存活 + 無 crash。
"""
from __future__ import annotations

import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_container_healthy, docker_logs, finalize, fuzz_target,
    tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.6.3",
    "title": "N3 介面模糊測試",
    "threat": "N3 robustness",
    "reference": "3GPP TS 33.501 §9.3",
    "phase": "P3",
    "note": "UDP fuzz 200 pkts 到 UPF:2152",
}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    target = "o5gs-upf"
    cap = Capture(container=target, bpf="udp port 2152 or icmp").start()
    try:
        # N3 走 UDP,不需 SCTP
        rc, out = fuzz_target("172.28.0.12", 2152, count=200, prefer_sctp=False)
        findings.append(f"fuzzer: rc={rc} {out.strip()}")
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists() and pcap.stat().st_size > 24:
        ev.copy(pcap, "n3.pcap")
        phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
        summ = tshark_decode(pcap, full=False)
        ev.save_text("tshark-summary.txt", summ[:200_000])

    running, crash = check_container_healthy(target)
    upf_log = docker_logs(target, since="2m", tail=500)
    ev.save_text("upf.log", upf_log)

    findings.append(f"UPF 容器仍運行: {running}")
    findings.append(f"UPF log 有 crash trace: {crash}")
    if not running:
        findings.append("❌ UPF 被 fuzz 打掛")
        status = "fail"
    elif crash:
        findings.append("❌ UPF log 含 crash/assertion trace")
        status = "fail"
    else:
        findings.append("✅ UPF 存活且無 crash trace")

    # Extra check: sudden ICMP storm from UPF = bad behavior
    import re
    if pcap and pcap.exists():
        summ2 = tshark_decode(pcap, full=False)
        icmp_out = len(re.findall(r"ICMP[^\n]*[Uu]nreachable", summ2))
        findings.append(f"UPF 回傳 ICMP Unreachable 數: {icmp_out} (應盡量為 0)")
        if icmp_out > 10:
            findings.append("⚠️ UPF 回 ICMP 過多,洩漏「該 port 開著」資訊")
    return finalize(META, Verdict(status, f"N3 fuzz: {status}", findings), ev)
