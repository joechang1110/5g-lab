"""6.1.1.1 — RRC 信令完整性保護.

3GPP TS 33.501 §6.4.3: RRC signalling on SRBs SHALL be integrity-protected
using NIA1/NIA2/NIA3 after AS SMC. NIA0 is permitted only for emergency.

Method (proxy via NAS SMC, mirroring 6.1.1.3 approach):
  - capture NGAP on AMF
  - trigger fresh UE re-registration
  - inspect UE log for 'Selected integrity[X]'; X != 0 required
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, docker_restart, finalize, tshark_decode, read_yaml, ROOT,
)

META = {
    "id": "6.1.1.1",
    "title": "RRC 信令完整性保護",
    "threat": "NR-Uu 介面威脅 — 用戶通信期竄改",
    "reference": "3GPP TS 33.501 §6.4.3",
    "phase": "P1",
    "description": "驗證 AS SMC 後 RRC 使用 NIA1/NIA2/NIA3 完整性保護.",
    "method": "NGAP pcap + UERANSIM UE log 'Selected integrity[X]' 驗 X != 0.",
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    status = "pass"

    sec = (read_yaml(ROOT / "configs" / "open5gs" / "amf.yaml").get("amf") or {}).get("security") or {}
    integ = sec.get("integrity_order", [])
    ev.save_json("amf_security.json", {"integrity_order": integ})
    findings.append(f"AMF integrity_order: {integ}")

    cap = Capture(container="o5gs-amf", bpf="sctp port 38412").start()
    try:
        docker_restart("ueransim-ue")
        end = _t.time() + 45
        attached = False
        while _t.time() < end:
            if re.search(r"Initial Registration is successful",
                         docker_logs("ueransim-ue", since="60s", tail=400)):
                attached = True
                break
            _t.sleep(1)
        # Drain: let any trailing NGAP PDUs (Registration Accept / Configuration
        # Update) flush to pcap before stopping the sidecar.
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists():
        ev.copy(pcap, "ngap.pcap")
        sz = pcap.stat().st_size
        if sz <= 64:
            findings.append(f"⚠️ pcap 為空(僅 {sz} bytes,無封包) — 抓包 race,本次僅依賴 UE log 證據")
        else:
            decoded = tshark_decode(pcap, full=True, protocols=["ngap", "nas-5gs"])
            ev.save_text("tshark-ngap-full.txt", decoded)
            if re.search(r"Security mode command|SecurityModeCommand|security-mode-command",
                         decoded, flags=re.IGNORECASE):
                findings.append("✅ NGAP pcap 含 NAS Security Mode Command")
            else:
                findings.append("⚠️ pcap 有封包但未解出 NAS SMC 字樣")

    ue_log = docker_logs("ueransim-ue", since="2m", tail=500)
    ev.save_text("ueransim-ue.log", ue_log)

    m = re.search(r"Selected integrity\[(\d+)\] ciphering\[(\d+)\]", ue_log)
    ia = None
    if m:
        ia = int(m.group(1))
        findings.append(f"UERANSIM UE 選用: integrity=NIA{ia}")
        if ia == 0:
            findings.append("❌ 選中 NIA0 (null integrity) — 違反 TS 33.501 §6.4.3")
            status = "fail"
        else:
            findings.append(f"✅ 完整性使用 NIA{ia}")
    else:
        findings.append("❓ UE log 未找到 Selected integrity[X] 行")
        status = "inconclusive"

    if not attached:
        findings.append("⚠️ UE 未完成 Initial Registration")
        if status == "pass":
            status = "inconclusive"

    summary = f"integrity=NIA{ia if ia is not None else '?'}; status={status}"
    return finalize(META, Verdict(status=status, summary=summary, findings=findings), ev)
