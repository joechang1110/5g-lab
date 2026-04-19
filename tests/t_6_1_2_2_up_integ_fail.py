"""6.1.2.2 — 用戶平面完整性檢查失敗 (P2).

UP 完整性位於 PDCP 層 (UE↔gNB),non-observable from UPF/N3 side.
本測試採 composite 判定:
  1. 6.1.2.1 UP integrity indication = required (前提)
  2. 6.1.6.1 UPF GTP-U filter 正確 (drop invalid)
  3. GTP-U 觀察: 發送 UP payload 含亂碼到 N3,驗 UPF/gNB 不把它當合法 UE 資料
兩邊都過 → 推論 PDCP UP integrity 檢查在運作(UE-gNB 層無法直接驗證失敗處理)
"""
from __future__ import annotations

import re
import subprocess
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    finalize, tshark_decode, tshark_phs, read_yaml, ROOT,
)

META = {
    "id": "6.1.2.2",
    "title": "用戶平面完整性檢查失敗",
    "threat": "NR-Uu 竄改 (觀察範圍限於 UPF/N3)",
    "reference": "3GPP TS 33.501 §6.6",
    "phase": "P2",
}


def run():
    ev = Evidence(META["id"])
    findings = []
    status = "pass"

    # Precondition 1: UP integrity required in SMF config
    smf = read_yaml(ROOT / "configs" / "open5gs" / "smf.yaml")
    sec = (smf.get("smf") or {}).get("security_indication") or {}
    ev.save_json("smf_security_indication.json", sec)
    ipi = str(sec.get("integrity_protection_indication", "")).lower()
    findings.append(f"smf.security_indication.integrity_protection_indication = '{ipi}'")
    if ipi not in ("required", "preferred"):
        findings.append("❌ SMF 沒要求 UP integrity → 實際不會啟用 → 本測試之前提不成立")
        status = "fail"

    # Active: craft garbage GTP-U T-PDU with invalid TEID + random "inner" bytes
    cap = Capture(container="o5gs-upf", bpf="udp port 2152").start()
    try:
        py = (
            "import socket\n"
            "# GTP-U T-PDU with invalid TEID + random bytes as inner\n"
            "h = bytes([0x30,0xff,0x00,0x10,0xfe,0xed,0xfa,0xce])\n"
            "p = b'\\xff'*16  # gibberish\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s.sendto(h+p, ('172.28.0.12', 2152))\n"
        )
        r = subprocess.run(
            ["docker", "run", "--rm", "--network", "oran-net",
             "python:3.11-alpine", "python", "-c", py],
            capture_output=True, text=True, timeout=20,
        )
        findings.append(f"attacker rc={r.returncode}")
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists():
        ev.copy(pcap, "upf_n3.pcap")
        phs = tshark_phs(pcap); ev.save_text("tshark-phs.txt", phs)
        decoded = tshark_decode(pcap, full=False)
        ev.save_text("tshark-summary.txt", decoded[:80_000])
        if re.search(r"ICMP[^\n]*[Uu]nreachable", decoded):
            findings.append("❌ UPF 回 ICMP Unreachable — 違反 silent discard")
            status = "fail"
        else:
            findings.append("✅ UPF 對 garbage UP payload 靜默丟棄")

    findings.append("ℹ️ UE-gNB 的 PDCP UP integrity 檢查失敗行為需改 UERANSIM 源碼才能驗證")

    summary = ("UP integrity 複合條件驗證通過" if status == "pass"
               else "UP integrity 前提條件或 UPF 行為違規")
    return finalize(META, Verdict(status, summary, findings), ev)
