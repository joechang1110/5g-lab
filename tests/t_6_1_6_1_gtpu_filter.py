"""6.1.6.1 — GTP-U 過濾功能測試 (P2 主動類).

3GPP TS 29.281 §5.1: UPF SHALL silently discard T-PDUs whose TEID does not
match any active session. TS 33.501 §9.3 additionally requires UPF to resist
spoofed/malformed GTP-U inputs from unauthorized sources.

Attack:
  向 UPF 的 2152/udp 送自製 GTP-U T-PDU,帶:
    - 隨機(未授權)TEID = 0xDEADBEEF
    - inner IP = 內部 "UE" payload,任意 src/dst
  合規行為:UPF 靜默丟棄,不回 ICMP unreachable,不轉送到 ogstun。

Method:
  1. 於 UPF netns 啟 tcpdump sidecar (udp/2152, icmp)
  2. 從 oran-net 上臨時跑 alpine 容器送 crafted UDP bytes
  3. 停 capture,解碼檢查:
     - ✅ crafted 封包進到 UPF (visible in pcap)
     - ✅ UPF 沒回 ICMP、沒回 GTP-U Error Indication 給任意來源
     - pcap 應該是「收到,靜默」
  4. 額外:檢 UPF log 是否有 "unknown TEID" 類訊息

本測試不能完整驗 "沒轉送到 ogstun" (需要 UPF 內部追蹤),但從網路可見的角度
dropping 行為可觀察。
"""
from __future__ import annotations

import re
import subprocess
import time as _t

from tests.framework import (
    Capture, Evidence, Verdict,
    docker_logs, finalize, tshark_decode, tshark_phs,
)

META = {
    "id": "6.1.6.1",
    "title": "GTP-U 過濾功能測試",
    "threat": "N3/Xn 介面威脅 — spoofed/malformed GTP-U",
    "reference": "3GPP TS 29.281 §5.1, TS 33.501 §9.3",
    "phase": "P2",
    "description": "送 crafted GTP-U T-PDU 帶未授權 TEID 到 UPF,驗 UPF 靜默丟棄.",
    "method": (
        "1) UPF netns 抓 udp/2152 + icmp\n"
        "2) 從 oran-net 上的 attacker container 送 GTP-U bytes (TEID=0xDEADBEEF)\n"
        "3) 停 capture,解碼;UPF 不應回 ICMP/Error Indication\n"
        "4) 檢 UPF log (可選)"
    ),
}

UPF_IP = "172.28.0.12"
CRAFTED_TEID = "deadbeef"


def _send_crafted_gtpu(target_ip: str, target_port: int = 2152) -> tuple[int, str]:
    """Send a hand-crafted GTP-U T-PDU from a throwaway alpine container on oran-net.

    Frame layout (13 bytes):
        GTP-U header (8):
          30       flags: ver=1, PT=1, no E/S/PN
          FF       msg type: T-PDU (0xFF)
          00 05    length (5)
          DE AD BE EF  TEID
        Payload (5 bytes): ASCII "HELLO"
    """
    py = (
        "import socket\n"
        "h = bytes([0x30,0xff,0x00,0x05,0xde,0xad,0xbe,0xef])\n"
        "p = b'HELLO'\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        f"s.sendto(h+p, ('{target_ip}', {target_port}))\n"
        "print('sent', len(h+p), 'bytes to', '{0}:{1}'.format('" + target_ip + f"', {target_port}))\n"
    )
    r = subprocess.run(
        ["docker", "run", "--rm", "--network", "oran-net",
         "python:3.11-alpine", "python", "-c", py],
        capture_output=True, text=True, timeout=30,
    )
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []
    status = "pass"

    # 1. Start capture
    cap = Capture(container="o5gs-upf", bpf="udp port 2152 or icmp").start()
    try:
        # 2. Send crafted GTP-U
        rc, out = _send_crafted_gtpu(UPF_IP)
        ev.save_text("attacker_stdout.txt", out)
        findings.append(f"attacker container rc={rc}: {out.strip()}")
        # 3. Let UPF process
        _t.sleep(3)
    finally:
        pcap = cap.stop()

    if not (pcap and pcap.exists() and pcap.stat().st_size > 64):
        findings.append("❌ 未能取得 pcap")
        return finalize(META, Verdict("inconclusive", "無 pcap", findings), ev)

    ev.copy(pcap, "upf_n3.pcap")
    decoded_sum = tshark_decode(pcap, full=False)
    ev.save_text("tshark-summary.txt", decoded_sum)
    decoded_full = tshark_decode(pcap, full=True, protocols=["gtp"])
    ev.save_text("tshark-full.txt", decoded_full[:200_000])
    phs = tshark_phs(pcap)
    ev.save_text("tshark-phs.txt", phs)

    # Check 1: crafted packet arrived (look for 0xdeadbeef in the full decode,
    # case-insensitive). Also treat Error Indication as arrival evidence.
    gtp_error = re.findall(r"Error Indication", decoded_sum + decoded_full, flags=re.IGNORECASE)
    teid_hit = bool(re.search(r"0x" + CRAFTED_TEID, decoded_full, flags=re.IGNORECASE))
    arrived = teid_hit or bool(gtp_error)
    if arrived:
        findings.append("✅ crafted GTP-U (TEID=0xDEADBEEF) 成功抵達 UPF" +
                        (" (依 Error Indication 推論)" if not teid_hit else ""))
    else:
        findings.append("❓ pcap 未見 crafted TEID,也無 Error Indication — attacker 沒送到 UPF?")
        status = "inconclusive"

    # Check 2: UPF's response
    icmp_out = re.findall(r"ICMP[^\n]*[Uu]nreachable", decoded_sum)
    if icmp_out:
        findings.append(f"❌ UPF 回傳 ICMP Unreachable x{len(icmp_out)} — 違反 silent discard")
        status = "fail"
    else:
        findings.append("✅ UPF 沒回 ICMP Unreachable")
    if gtp_error:
        findings.append(f"⚠️ UPF 回傳 GTP-U Error Indication x{len(gtp_error)} — TS 29.281 允許,"
                        "但會洩漏「此 TEID 不存在」資訊,嚴格部署建議關閉")
    else:
        findings.append("✅ UPF 沒回 GTP-U Error Indication (嚴格 silent discard)")

    # Check 3: UPF log for "unknown TEID" / "unable to decode" warnings
    upf_log = docker_logs("o5gs-upf", since="1m", tail=400)
    ev.save_text("upf.log", upf_log)
    if re.search(r"unknown TEID|unable to decode|invalid GTP", upf_log, flags=re.IGNORECASE):
        findings.append("ℹ️ UPF log 有記錄此事件")

    summary = ("UPF 正確靜默丟棄未授權 GTP-U" if status == "pass"
               else "UPF 對 crafted GTP-U 有異常回應" if status == "fail"
               else "未能驗證 UPF 丟棄行為")
    return finalize(META, Verdict(status, summary, findings), ev)
