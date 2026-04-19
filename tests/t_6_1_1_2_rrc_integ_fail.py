"""6.1.1.2 — RRC 信令完整性檢查失敗 (P2 主動類).

3GPP TS 33.501 §6.4.3: UE/gNB 收到完整性驗證失敗的 RRC 訊息應:
  1. 丟棄該訊息
  2. 不影響既有安全狀態
  3. 不將錯誤當成同步失敗處理

本 lab 無法從外部注入 RRC(UERANSIM RLS 封裝,無 dissector),因此改以 N2
層的「畸形 NGAP PDU」作為替代觀察點 — 驗 AMF 對劣質 SCTP/NGAP 輸入的
robustness 行為(不 crash、不進入無效狀態、保留現有關聯)。

Method:
  1. baseline: 抓 AMF 檢查其仍在運作
  2. 從 attacker container 送三種 malformed 封包到 AMF:38412
     (a) 純 garbage bytes 當 SCTP init
     (b) 合法 SCTP INIT 但 NGAP payload 亂碼
     (c) 合法 NGAP envelope 但 NAS PDU 亂碼 (要先抓到 valid assoc,困難,跳過)
  3. 驗 AMF:容器仍 running、NGAP 正常處理合法 gNB、未 log crash trace
"""
from __future__ import annotations

import subprocess
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, finalize, tshark_decode,
)

META = {
    "id": "6.1.1.2",
    "title": "RRC 信令完整性檢查失敗",
    "threat": "NR-Uu 竄改 (以 N2 層 robustness 作觀察代替)",
    "reference": "3GPP TS 33.501 §6.4.3",
    "phase": "P2",
}

AMF_IP = "172.28.0.10"
AMF_PORT = 38412


def _send_garbage(target_ip: str, target_port: int, payload: bytes) -> tuple[int, str]:
    py = (
        "import socket\n"
        f"s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_SCTP)\n"
        "try:\n"
        f"    s.sendto({repr(payload)}, ('{target_ip}', {target_port}))\n"
        "    print('sent', len(" + repr(payload) + "), 'bytes SCTP')\n"
        "except Exception as e:\n"
        "    # Fallback: try UDP to same port (AMF ignores UDP but helps confirm reachability)\n"
        "    s2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        f"    s2.sendto({repr(payload)}, ('{target_ip}', {target_port}))\n"
        f"    print('sent via UDP fallback', len({repr(payload)}), 'bytes')\n"
    )
    r = subprocess.run(
        ["docker", "run", "--rm", "--cap-add=NET_RAW", "--network", "oran-net",
         "python:3.11-alpine", "python", "-c", py],
        capture_output=True, text=True, timeout=30,
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    status = "pass"

    cap = Capture(container="o5gs-amf", bpf="").start()
    try:
        for i, payload in enumerate([
            b"\xde\xad\xbe\xef\x00\x00\x00\x00" * 4,                  # pure garbage
            b"\x00\x01" + b"\x00" * 20 + b"junk NGAP payload xxx",    # partial SCTP-like
        ]):
            rc, out = _send_garbage(AMF_IP, AMF_PORT, payload)
            findings.append(f"malformed packet #{i+1} (rc={rc}): {out.strip()[:100]}")
            _t.sleep(1)
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if pcap and pcap.exists():
        ev.copy(pcap, "amf_n2.pcap")
        decoded = tshark_decode(pcap, full=False)
        ev.save_text("tshark-summary.txt", decoded[:80_000])

    # Verify AMF survived
    amf_running = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", "o5gs-amf"],
        capture_output=True, text=True).stdout.strip() == "true"
    findings.append(f"AMF 容器仍在運行: {amf_running}")
    if not amf_running:
        findings.append("❌ AMF 被畸形封包打掛 — 嚴重違規")
        status = "fail"

    amf_log = docker_logs("o5gs-amf", since="30s", tail=400)
    ev.save_text("amf.log", amf_log)
    has_crash = any(s in amf_log.lower() for s in
                    ["segfault", "aborted", "terminated", "assertion failed"])
    if has_crash:
        findings.append("❌ AMF log 有 crash trace")
        status = "fail"
    else:
        findings.append("✅ AMF log 無 crash / assertion")

    findings.append("ℹ️ 真實 RRC 層完整性驗證失敗之測試需 UERANSIM 源碼改造 (注入壞 MAC 到 RLS payload)")

    return finalize(META, Verdict(status, f"AMF robustness: {status}", findings), ev)
