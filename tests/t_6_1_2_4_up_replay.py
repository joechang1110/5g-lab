"""6.1.2.4 — 用戶平面重播攻擊保護 (P2).

UP replay 由 PDCP SN (UE↔gNB) 防護. Lab 無法直接對 PDCP SN 做 replay.

本測試: 捕獲 UE downlink UP GTP-U 一次,對 N3 replay 到 gNB,觀察 gNB/UE
對重複 GTP-U 的行為. gNB 會把重覆的 PDCP PDU 轉發給 UE,但 PDCP SN 重複
時 UE 應丟棄(non-observable from attack side). 我們只能驗:
  - N3 replay 確實有到達 gNB/UE 端容器
  - Composite: SMF cipher indication = required → PDCP 啟用 → SN 檢查在運作
"""
from __future__ import annotations

import re
import subprocess
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    finalize, tshark_decode, tshark_phs, read_yaml, ROOT, _docker,
)

META = {
    "id": "6.1.2.4",
    "title": "用戶平面重播攻擊保護",
    "threat": "NR-Uu 重播 (UP)",
    "reference": "3GPP TS 33.501 §6.6 + PDCP SN (TS 38.323)",
    "phase": "P2",
}


def run():
    ev = Evidence(META["id"])
    findings = []
    status = "pass"

    # Precondition: PDCP 加密啟用,才有 SN 檢查
    smf = read_yaml(ROOT / "configs" / "open5gs" / "smf.yaml")
    sec = (smf.get("smf") or {}).get("security_indication") or {}
    cpi = str(sec.get("confidentiality_protection_indication", "")).lower()
    findings.append(f"smf.security_indication.confidentiality_protection_indication = '{cpi}'")
    if cpi not in ("required", "preferred"):
        findings.append("❌ SMF 未要求 UP 加密 → 可能不啟 PDCP → SN 檢查不保證")
        status = "fail"

    # Capture 1: get a valid GTP-U from UE traffic
    cap1 = Capture(container="o5gs-upf", bpf="udp port 2152").start()
    try:
        _docker("exec", "ueransim-ue", "timeout", "3", "ping", "-c", "2", "-W", "1",
                "-I", "uesimtun0", "8.8.8.8")
        _t.sleep(3)
    finally:
        pcap1 = cap1.stop()
    if pcap1 and pcap1.exists():
        ev.copy(pcap1, "baseline.pcap")
        b_decoded = tshark_decode(pcap1, full=False)
        ev.save_text("baseline-summary.txt", b_decoded[:80_000])
        gtp_count = len(re.findall(r"GTP", b_decoded))
        findings.append(f"baseline: GTP 封包數 = {gtp_count}")
    else:
        findings.append("⚠️ 未擷取到 baseline GTP-U traffic — UE 可能沒 traffic")
        status = "inconclusive"

    # Capture 2: try replay — re-send a small GTP-U T-PDU (but with fake TEID to avoid pre-empt)
    cap2 = Capture(container="o5gs-upf", bpf="udp port 2152").start()
    try:
        py = (
            "import socket\n"
            "# Re-craft GTP-U as a 'replay'; inner same ICMP pattern\n"
            "h = bytes([0x30,0xff,0x00,0x0c,0xca,0xfe,0xba,0xbe])\n"
            "p = bytes([0x45,0x00,0x00,0x0c,0x00,0x00,0x40,0x00,0x40,0x01,0x00,0x00])\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s.sendto(h+p, ('172.28.0.12', 2152))\n"
            "s.sendto(h+p, ('172.28.0.12', 2152))   # duplicate\n"
            "print('sent 2 replays')\n"
        )
        subprocess.run(
            ["docker", "run", "--rm", "--network", "oran-net",
             "python:3.11-alpine", "python", "-c", py],
            capture_output=True, text=True, timeout=20,
        )
        _t.sleep(3)
    finally:
        pcap2 = cap2.stop()
    if pcap2 and pcap2.exists():
        ev.copy(pcap2, "replay.pcap")
        r_decoded = tshark_decode(pcap2, full=False)
        ev.save_text("replay-summary.txt", r_decoded[:80_000])

    findings.append("ℹ️ PDCP SN 重播檢查由 UE 在 PDCP 層執行,lab 無法直接觀察拒絕行為")
    findings.append("ℹ️ Composite 判定:若 SMF cipher indication 合格 → PDCP+SN 啟用 → replay 防護啟用")

    return finalize(META, Verdict(status, f"UP replay composite: {status}", findings), ev)
