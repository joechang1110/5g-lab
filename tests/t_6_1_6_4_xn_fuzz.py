"""6.1.6.4 — Xn 介面模糊測試 (P3).

3GPP TS 33.501 §9.4: gNB 的 Xn SCTP 端 (port 38422 for XnAP, 2152 for
Xn-U GTP-U) 應抗畸形輸入.

Lab 限制: UERANSIM gNB 預設可能不開 Xn listener (需 Xn enabled config).
本測試先探測 gNB 是否 listen 38422,若否則回 inconclusive,若有才 fuzz。
"""
from __future__ import annotations

import subprocess
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_container_healthy, docker_logs, finalize, fuzz_target,
    tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.6.4",
    "title": "Xn 介面模糊測試",
    "threat": "Xn robustness",
    "reference": "3GPP TS 33.501 §9.4",
    "phase": "P3",
    "note": "UERANSIM 預設不開 Xn listener;無 listener 時回 inconclusive",
}


def _port_open(target_ip: str, target_port: int) -> bool:
    py = (
        "import socket\n"
        f"s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132)\n"
        "s.settimeout(1)\n"
        "try:\n"
        f"    s.connect(('{target_ip}', {target_port}))\n"
        "    print('OPEN')\n"
        "except Exception as e:\n"
        "    print(f'CLOSED: {e}')\n"
    )
    r = subprocess.run(
        ["docker", "run", "--rm", "--network", "oran-net", "python:3.11-alpine",
         "python", "-c", py],
        capture_output=True, text=True, timeout=15,
    )
    return "OPEN" in (r.stdout or "")


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    target = "ueransim-gnb"
    gnb_ip = "172.28.0.30"
    xn_port = 38422

    # Probe whether Xn listener is up
    if not _port_open(gnb_ip, xn_port):
        findings.append(f"❓ gNB1 {gnb_ip}:{xn_port} (XnAP SCTP) 未 listen — UERANSIM 預設不啟 Xn")
        findings.append("判定 inconclusive;實機 gNB 有 Xn 時才可 active")
        return finalize(META, Verdict("inconclusive", "Xn listener 未啟動", findings), ev)

    cap = Capture(container=target, bpf="").start()
    try:
        rc, out = fuzz_target(gnb_ip, xn_port, count=200)
        findings.append(f"fuzzer: rc={rc} {out.strip()}")
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists() and pcap.stat().st_size > 24:
        ev.copy(pcap, "xn.pcap")
        phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)

    running, crash = check_container_healthy(target)
    gnb_log = docker_logs(target, since="2m", tail=500)
    ev.save_text("gnb.log", gnb_log)

    findings.append(f"gNB1 容器仍運行: {running}")
    findings.append(f"gNB1 log 有 crash trace: {crash}")
    if not running:
        findings.append("❌ gNB1 被 fuzz 打掛")
        status = "fail"
    elif crash:
        findings.append("❌ gNB1 log 含 crash")
        status = "fail"
    else:
        findings.append("✅ gNB1 存活且無 crash trace")

    return finalize(META, Verdict(status, f"Xn fuzz: {status}", findings), ev)
