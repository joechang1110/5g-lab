"""4g.6.1.1.1 — LTE RRC 信令完整性保護 (EIA).

3GPP TS 33.401 §7.4: AS signalling over SRB SHALL be integrity protected with
EIA1/EIA2/EIA3 after AS SMC; EIA0 forbidden except emergency bearer.

Method: check MME config integrity_order; capture S1-MME (SCTP 36412) during
UE attach, decode NAS-EPS Security Mode Command for selected EIA.
"""
from __future__ import annotations
import re, time as _t
from tests.framework import (Capture, Evidence, Verdict, docker_logs,
    docker_restart, finalize, tshark_decode, read_yaml, ROOT)

META = {"id": "4g.6.1.1.1", "title": "LTE RRC 信令完整性保護 (EIA)",
        "threat": "LTE-Uu 竄改", "reference": "TS 33.401 §7.4", "phase": "P1",
        "method": "MME config + S1-MME pcap 檢 NAS EPS SMC 選中的 EIA"}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    mme = read_yaml(ROOT / "configs" / "epc" / "mme.yaml")
    sec = (mme.get("mme") or {}).get("security") or {}
    integ = sec.get("integrity_order", [])
    ev.save_json("mme_security.json", sec)
    findings.append(f"MME integrity_order: {integ}")
    if not integ or [a for a in integ if str(a).upper() != "EIA0"] == []:
        findings.append("❌ 清單無強演算法可選")
        status = "fail"
    elif str(integ[0]).upper() == "EIA0":
        findings.append("❌ EIA0 在清單首位 — 偏好 null integrity")
        status = "fail"

    cap = Capture(container="epc-mme", bpf="sctp port 36412").start()
    try:
        docker_restart("srsran-ue")
        end = _t.time() + 45
        while _t.time() < end:
            if re.search(r"Attach (Accept|Complete)|tun_srsue",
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
        m = re.search(r"Selected NAS security algorithms.*?EPS integrity algorithm ([^\n]+)", decoded, flags=re.DOTALL)
        if m:
            findings.append(f"NAS SMC selected integrity: {m.group(1).strip()}")
        if re.search(r"Security mode command|SecurityModeCommand", decoded, flags=re.IGNORECASE):
            findings.append("✅ S1-MME pcap 含 NAS Security Mode Command")
        else:
            findings.append("⚠️ 未在 pcap 解出 NAS SMC")
    else:
        findings.append("⚠️ 未取得 S1-MME pcap 或 pcap 為空")
        if status == "pass": status = "inconclusive"

    return finalize(META, Verdict(status, f"LTE integrity: {status}", findings), ev)
