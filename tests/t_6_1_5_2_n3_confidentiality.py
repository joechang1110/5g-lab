"""6.1.5.2 — N3 介面機密性保護.

3GPP TS 33.501 §9.3: N3 (UPF↔gNB, GTP-U) SHALL be protected by NDS/IP.
Check for IPsec ESP wrapping GTP-U during UE data-plane traffic.
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    check_esp, finalize, tshark_decode, tshark_phs, _docker,
)

META = {
    "id": "6.1.5.2",
    "title": "N3 介面機密性保護",
    "threat": "N3 介面威脅 — 竊聽",
    "reference": "3GPP TS 33.501 §9.3",
    "phase": "P1",
    "description": "驗證 UPF↔gNB 的 GTP-U 是否由 IPsec ESP 保護.",
    "method": "於 UPF 抓包,觸發 UE 送資料 (ping 8.8.8.8 內部不達但會產生 GTP-U Echo/Session data),檢 PHS.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    cap = Capture(container="o5gs-upf", bpf="").start()
    try:
        # best-effort data plane trigger via ue1 tun
        _docker("exec", "ueransim-ue", "timeout", "3", "ping", "-c", "3", "-W", "1", "-I", "uesimtun0", "8.8.8.8")
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists()):
        return finalize(META, Verdict("inconclusive", "未能取得 pcap", ["capture 失敗"]), ev)

    ev.copy(pcap, "n3.pcap")
    phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
    summ = tshark_decode(pcap, full=False); ev.save_text("tshark-summary.txt", summ[:200_000])

    status, f2 = check_esp(phs, summ, label="N3", cleartext_proto="gtp")
    findings.extend(f2)
    summary = ("N3 受 IPsec" if status == "pass" else
               "N3 明文" if status == "fail" else "無法判定")
    return finalize(META, Verdict(status, summary, findings), ev)
