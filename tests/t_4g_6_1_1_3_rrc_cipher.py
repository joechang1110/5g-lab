"""4g.6.1.1.3 — LTE RRC 信令加密 (EEA). 同 4g.6.1.1.1 但檢 ciphering。"""
from __future__ import annotations
import re, time as _t
from tests.framework import (Capture, Evidence, Verdict, docker_logs,
    docker_restart, finalize, tshark_decode, read_yaml, ROOT)

META = {"id": "4g.6.1.1.3", "title": "LTE RRC 信令加密 (EEA)",
        "threat": "LTE-Uu 竊聽", "reference": "TS 33.401 §7.4", "phase": "P1",
        "method": "MME config + S1-MME pcap 檢 NAS EPS SMC 選中的 EEA"}


def run():
    ev = Evidence(META["id"]); findings = []; status = "pass"
    mme = read_yaml(ROOT / "configs" / "epc" / "mme.yaml")
    sec = (mme.get("mme") or {}).get("security") or {}
    ciph = sec.get("ciphering_order", [])
    ev.save_json("mme_security.json", sec)
    findings.append(f"MME ciphering_order: {ciph}")
    non_null = [a for a in ciph if str(a).upper() != "EEA0"]
    if not ciph:
        findings.append("❌ ciphering_order 未設定")
        status = "fail"
    elif not non_null:
        findings.append("❌ 清單僅含 EEA0,無強演算法")
        status = "fail"
    elif str(ciph[0]).upper() == "EEA0":
        findings.append("❌ EEA0 在清單首位")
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
        m = re.search(r"EPS encryption algorithm ([^\n]+)", decoded)
        if m:
            alg = m.group(1).strip()
            findings.append(f"NAS SMC selected encryption: {alg}")
            if re.search(r"EEA0", alg):
                findings.append("❌ UE 實際使用 EEA0 — 違反 TS 33.401 §7.4")
                status = "fail"
        if re.search(r"Security mode command|SecurityModeCommand", decoded, flags=re.IGNORECASE):
            findings.append("✅ pcap 含 NAS SMC")
    else:
        findings.append("⚠️ 無 pcap")
        if status == "pass": status = "inconclusive"

    return finalize(META, Verdict(status, f"LTE cipher: {status}", findings), ev)
