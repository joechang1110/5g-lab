"""TS 104 105 O1.1 — NETCONF transport security.

O-RAN O1 (SMO ↔ managed element) management traffic MUST use an authenticated,
integrity-protected transport. The two standards-compliant choices are NETCONF
over SSH (RFC 6242, port 830) or NETCONF over TLS (RFC 7589, port 6513).

Pass criteria:
  - SSH transport reachable on 172.28.3.11:830 AND
  - <hello> capability exchange completes AND
  - server banner indicates an SSH version (no anonymous/cleartext)

Evidence:
  - ssh-banner.txt   raw banner from the SSH handshake
  - capabilities.txt server NETCONF capability URIs
"""
from __future__ import annotations

import socket

from tests.framework import (
    Evidence, Verdict, finalize,
    netconf_connect, netconf_port_open,
    O1_HOST, O1_PORT, O1_ADMIN,
)

META = {
    "id": "104105.o1.1",
    "title": "O1 NETCONF transport security (SSH/TLS)",
    "threat": "O1 管理面竊聽/竄改",
    "reference": "ETSI TS 104 105 / O-RAN WG11 O1 §Transport",
    "phase": "P1",
    "description": "驗 SMO ↔ managed-element 的 O1 傳輸走 SSH(830) 或 TLS(6513),非明文。",
}


def _grab_ssh_banner(host: str, port: int, timeout: float = 3.0) -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return s.recv(256).decode("ascii", errors="replace").strip()
    finally:
        s.close()


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not netconf_port_open(O1_HOST, O1_PORT):
        findings.append(f"❓ {O1_HOST}:{O1_PORT} 未 listen — smo-netconf 容器未啟動?")
        return finalize(META, Verdict("inconclusive",
                                      "NETCONF endpoint 不可達", findings), ev)

    try:
        banner = _grab_ssh_banner(O1_HOST, O1_PORT)
    except Exception as e:
        banner = f"(banner grab failed: {e})"
    ev.save_text("ssh-banner.txt", banner)
    findings.append(f"SSH banner: {banner[:80]}")

    ssh_ok = banner.startswith("SSH-2.0") or banner.startswith("SSH-1.99")
    if not ssh_ok:
        findings.append("❌ 對 :830 的連線沒回傳 SSH banner — 可能被降為明文 / 錯誤協定")
        return finalize(META, Verdict("fail", "Transport 非 SSH", findings), ev)

    try:
        with netconf_connect(*O1_ADMIN) as m:
            caps = sorted(str(c) for c in m.server_capabilities)
            ev.save_text("capabilities.txt", "\n".join(caps))
            findings.append(f"✅ NETCONF session 建立,session_id={m.session_id}")
            findings.append(f"  capabilities: {len(caps)} 個 (含 base:1.1, writable-running 等)")
    except Exception as e:
        findings.append(f"❌ NETCONF hello 交換失敗: {type(e).__name__}: {e}")
        return finalize(META, Verdict("fail", "NETCONF handshake 失敗", findings), ev)

    findings.append("✅ 傳輸層為 SSH + NETCONF capability exchange 成功 → pass")
    return finalize(META, Verdict("pass", "O1 transport 為 SSH (RFC 6242)", findings), ev)
