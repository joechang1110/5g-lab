"""6.1.1.3 — RRC 信令加密.

3GPP TS 33.501 §6.4.4: RRC signalling over SRB SHALL be ciphered using
NEA1/NEA2/NEA3 after AS SMC; NEA0 (null cipher) is only for emergency calls.

UERANSIM's RLS wraps RRC in UDP and is not dissectable by Wireshark. As a
standards-traceable proxy this test inspects:
  (a) the NAS Security Mode Command selected ciphering (AMF → UE, visible on N2);
  (b) UERANSIM UE container log line "Selected integrity[X] ciphering[Y]";
  (c) AMF ciphering_order config to show what the network is willing to offer.
Any NEA0 selection is flagged FAIL.
"""
from __future__ import annotations

import re

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, docker_restart, finalize, tshark_decode, read_yaml,
    ROOT,
)

META = {
    "id": "6.1.1.3",
    "title": "RRC 信令加密",
    "threat": "NR-Uu 介面威脅 — 竊聽",
    "reference": "3GPP TS 33.501 §6.4.4",
    "phase": "P1",
    "description": "驗證 AS SMC 後 RRC 使用 NEA1/NEA2/NEA3 (非 NEA0).",
    "method": (
        "1) 於 AMF 容器啟動 tcpdump sidecar (sctp port 38412) 抓 N2\n"
        "2) docker restart ueransim-ue 觸發重新註冊\n"
        "3) 等 UE log 出現 'Initial Registration is successful'\n"
        "4) 解 pcap (ngap+nas-5gs),擷取 UE 端 'Selected integrity[X] ciphering[Y]'\n"
        "5) 檢查 ciphering != 0 (NEA0),否則標記違規"
    ),
}


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    status = "pass"

    amf_cfg = read_yaml(ROOT / "configs" / "open5gs" / "amf.yaml")
    security = (amf_cfg.get("amf") or {}).get("security") or {}
    cipher_order = security.get("ciphering_order", [])
    integ_order = security.get("integrity_order", [])
    ev.save_json("amf_security.json", {"ciphering_order": cipher_order, "integrity_order": integ_order})
    findings.append(f"AMF ciphering_order: {cipher_order or '(未設定)'}")
    findings.append(f"AMF integrity_order: {integ_order or '(未設定)'}")

    cap = Capture(container="o5gs-amf", bpf="sctp port 38412").start()
    try:
        docker_restart("ueransim-ue")
        # Give registration up to 45s.
        import time as _t
        end = _t.time() + 45
        attached = False
        while _t.time() < end:
            if re.search(r"Initial Registration is successful", docker_logs("ueransim-ue", since="60s", tail=400)):
                attached = True
                break
            _t.sleep(1)
        _t.sleep(3)  # drain trailing NGAP PDUs
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists():
        ev.copy(pcap, "ngap.pcap")
        sz = pcap.stat().st_size
        if sz <= 64:
            findings.append(f"⚠️ pcap 為空(僅 {sz} bytes)— 抓包 race,依 UE log 證據判定")
        else:
            decoded = tshark_decode(pcap, full=True, protocols=["ngap", "nas-5gs"])
            ev.save_text("tshark-ngap-full.txt", decoded)
            phs = tshark_decode(pcap, full=False)
            ev.save_text("tshark-summary.txt", phs)
            if re.search(r"Security mode command|SecurityModeCommand|security-mode-command",
                         decoded, flags=re.IGNORECASE):
                findings.append("✅ NGAP pcap 含 NAS Security Mode Command")
            else:
                findings.append("⚠️ pcap 有封包但未解出 NAS SMC 字樣")
    else:
        findings.append("❌ 未能產生 pcap 檔")
        status = "inconclusive"

    ue_log = docker_logs("ueransim-ue", since="2m", tail=500)
    ev.save_text("ueransim-ue.log", ue_log)

    m = re.search(r"Selected integrity\[(\d+)\] ciphering\[(\d+)\]", ue_log)
    if m:
        ia, ea = int(m.group(1)), int(m.group(2))
        findings.append(f"UERANSIM UE 選用: integrity=NIA{ia}, ciphering=NEA{ea}")
        if ea == 0:
            findings.append("❌ 選中 NEA0 (null cipher) — 違反 3GPP TS 33.501 §6.4.4")
            status = "fail"
        else:
            findings.append(f"✅ NAS 加密使用 NEA{ea}")
    else:
        findings.append("❓ UE log 未找到 'Selected integrity[X] ciphering[Y]' 行")
        if status == "pass":
            status = "inconclusive"

    if not attached:
        findings.append("⚠️ UE 未在 45 秒內完成 Initial Registration")
        if status == "pass":
            status = "inconclusive"

    summary = f"status={status}; ciphering=NEA{ea if m else '?'}; integrity=NIA{ia if m else '?'}"
    return finalize(META, Verdict(status=status, summary=summary, findings=findings), ev)
