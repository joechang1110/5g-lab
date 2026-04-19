"""6.1.6.2 — N2 介面模糊測試 (P3).

3GPP TS 33.501 §9.2 + general NF robustness: AMF 的 N2 SCTP endpoint 應能
抗隨機畸形輸入,不 crash、不洩漏記憶體、不留下髒狀態。

Scope: 本 lab 用 transport-layer fuzz(隨機 8-512 bytes 的 SCTP/UDP
payload × 200),不是協定感知 grammar fuzz(需 AFL/boofuzz 級工具)。
判定以「容器存活 + 無 crash trace」為核心。
"""
from __future__ import annotations

import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_container_healthy, docker_logs, finalize, fuzz_target,
    tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.6.2",
    "title": "N2 介面模糊測試",
    "threat": "N2 robustness",
    "reference": "3GPP TS 33.501 §9.2",
    "phase": "P3",
    "note": "transport-layer fuzz (200 pkts SCTP→UDP fallback);非 grammar-aware",
}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    target = "o5gs-amf"
    cap = Capture(container=target, bpf="").start()
    try:
        rc, out = fuzz_target("172.28.0.10", 38412, count=200)
        findings.append(f"fuzzer: rc={rc} {out.strip()}")
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists() and pcap.stat().st_size > 24:
        ev.copy(pcap, "n2.pcap")
        phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
        summ = tshark_decode(pcap, full=False)
        ev.save_text("tshark-summary.txt", summ[:200_000])

    running, crash = check_container_healthy(target)
    amf_log = docker_logs(target, since="2m", tail=500)
    ev.save_text("amf.log", amf_log)

    findings.append(f"AMF 容器仍運行: {running}")
    findings.append(f"AMF log 有 crash trace: {crash}")
    if not running:
        findings.append("❌ AMF 被 fuzz 打掛")
        status = "fail"
    elif crash:
        findings.append("❌ AMF log 含 crash/assertion trace")
        status = "fail"
    else:
        findings.append("✅ AMF 存活且無 crash trace")

    findings.append("ℹ️ 完整 grammar-aware 測試建議用 boofuzz / AFL++ 長跑 (小時級)")
    return finalize(META, Verdict(status, f"N2 fuzz: {status}", findings), ev)
