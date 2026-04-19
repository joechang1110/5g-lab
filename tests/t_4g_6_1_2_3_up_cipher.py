"""4g.6.1.2.3 — UE/eNB 用戶平面加密.

LTE 的 UP 加密由 eNB 根據 AS SMC 與 UE 協商的演算法套用。本 lab 無法看
S1-U 加密後的 payload (PDCP),因此改採:
  - MME config 的 ciphering_order 推論 AS 演算法選擇
  - S1-MME pcap 的 Initial Context Setup Request 中 UE Security Capabilities
"""
from __future__ import annotations
import re, time as _t
from tests.framework import (Capture, Evidence, Verdict, docker_logs,
    docker_restart, finalize, tshark_decode, read_yaml, ROOT)

META = {"id": "4g.6.1.2.3", "title": "LTE UE/eNB 用戶平面加密",
        "threat": "LTE-Uu 竊聽", "reference": "TS 33.401 §7.3", "phase": "P1",
        "method": "MME config + Initial Context Setup Request 的 UE Security Capabilities"}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    sec = (read_yaml(ROOT / "configs" / "epc" / "mme.yaml").get("mme") or {}).get("security") or {}
    ciph = sec.get("ciphering_order", [])
    ev.save_json("mme_security.json", sec)
    findings.append(f"MME ciphering_order: {ciph}")
    non_null = [a for a in ciph if str(a).upper() != "EEA0"]
    if not non_null:
        findings.append("❌ 無非 EEA0 的演算法可套用 → UP 無法加密")
        status = "fail"

    cap = Capture(container="epc-mme", bpf="sctp port 36412").start()
    try:
        docker_restart("srsran-ue")
        end = _t.time() + 45
        while _t.time() < end:
            if re.search(r"Attach Complete|tun_srsue",
                         docker_logs("srsran-ue", since="60s", tail=500)):
                break
            _t.sleep(1)
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists() and pcap.stat().st_size > 64:
        ev.copy(pcap, "s1mme.pcap")
        decoded = tshark_decode(pcap, full=True, protocols=["s1ap", "nas-eps"])
        ev.save_text("tshark-s1ap-full.txt", decoded)
        if re.search(r"InitialContextSetupRequest|Initial Context Setup", decoded):
            findings.append("✅ pcap 含 InitialContextSetupRequest (攜帶 UE Security Capabilities)")
        else:
            findings.append("⚠️ 未見 Initial Context Setup")
            if status == "pass": status = "inconclusive"
    else:
        findings.append("⚠️ 無 pcap")
        if status == "pass": status = "inconclusive"

    return finalize(META, Verdict(status, f"LTE UP cipher: {status}", findings), ev)
