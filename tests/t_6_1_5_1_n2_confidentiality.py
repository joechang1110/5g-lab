"""6.1.5.1 — N2 介面機密性保護.

3GPP TS 33.501 §9.2: N2 interface SHALL be protected by NDS/IP (IPsec ESP)
between gNB and AMF. If the deployment trusts physical security (single-site
lab), IPsec MAY be disabled — but this SHALL be documented.

Verification: capture on AMF netns during a fresh registration, then run tshark
protocol hierarchy. If the capture contains IPv4 proto 50 (ESP) wrapping SCTP,
the N2 link is ciphered. If raw SCTP to port 38412 is visible with decodable
NGAP PDUs, N2 is *not* confidentiality-protected.
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, docker_restart, finalize, tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.5.1",
    "title": "N2 介面機密性保護",
    "threat": "N2 介面威脅 — 竊聽",
    "reference": "3GPP TS 33.501 §9.2",
    "phase": "P1",
    "description": "驗證 N2 (gNB↔AMF SCTP) 是否由 IPsec ESP 保護.",
    "method": (
        "1) 於 AMF 啟動 tcpdump (全部流量,無 BPF)\n"
        "2) 觸發 UE 重新註冊產生 N2 流量\n"
        "3) 執行 tshark PHS 與 summary\n"
        "4) 找尋 ESP(IPv4 proto 50) vs 明文 NGAP"
    ),
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    cap = Capture(container="o5gs-amf", bpf="").start()
    try:
        docker_restart("ueransim-ue")
        end = _t.time() + 45
        while _t.time() < end:
            if re.search(r"Initial Registration is successful",
                         docker_logs("ueransim-ue", since="60s", tail=400)):
                break
            _t.sleep(1)
        cap.wait(2)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists()):
        return finalize(META,
                        Verdict(status="inconclusive",
                                summary="未能擷取到 pcap",
                                findings=["capture 失敗"]),
                        ev)

    ev.copy(pcap, "n2.pcap")
    phs = tshark_phs(pcap)
    ev.save_text("tshark-phs.txt", phs)
    summary_txt = tshark_decode(pcap, full=False)
    ev.save_text("tshark-summary.txt", summary_txt[:200_000])

    has_esp = bool(re.search(r"\besp\b", phs, flags=re.IGNORECASE))
    has_ngap_cleartext = "ngap" in phs.lower() and "sctp" in phs.lower()

    if has_esp and not has_ngap_cleartext:
        status = "pass"
        findings.append("✅ 觀察到 ESP (IPsec),未見明文 NGAP")
    elif has_esp and has_ngap_cleartext:
        status = "inconclusive"
        findings.append("⚠️ 同時看到 ESP 與明文 NGAP,請確認是否只有部分流量走 IPsec")
    elif has_ngap_cleartext:
        status = "fail"
        findings.append("❌ N2 為明文 SCTP/NGAP,無 IPsec 保護 — 不符 TS 33.501 §9.2")
        findings.append("本 lab 為單主機 Docker 網路,預設無 IPsec。生產環境需啟用 NDS/IP。")
    else:
        status = "inconclusive"
        findings.append("❓ PHS 既無 ESP 也無 NGAP — 可能未擷取到 N2 流量")

    summary = ("N2 受 IPsec 保護" if status == "pass" else
               "N2 為明文" if status == "fail" else "無法判定")
    return finalize(META, Verdict(status=status, summary=summary, findings=findings), ev)
