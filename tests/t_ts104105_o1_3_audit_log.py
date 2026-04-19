"""TS 104 105 O1.3 — O1 管理操作稽核日誌.

O-RAN O1 管理面必須留下可追溯的稽核紀錄。本 lab 的 netopeer2-server 以 -v2
啟動,RPC / session 事件會寫到 stderr → supervisord → docker logs,形成
audit trail。

驗證方式:
  1. 以 admin 身分開 session 並送出一筆可識別的 edit-config(含獨特 marker)
  2. 以 reader 身分送出會被拒的 edit-config
  3. 掃 docker logs,檢查是否同時出現 session 建立與 RPC 處理的紀錄
"""
from __future__ import annotations

import re
import time as _t

from tests.framework import (
    Evidence, Verdict, finalize, netconf_connect, docker_logs,
    O1_HOST, O1_PORT, O1_ADMIN, O1_READER, netconf_port_open,
)

META = {
    "id": "104105.o1.3",
    "title": "O1 管理操作稽核日誌",
    "threat": "O1 無可追溯性",
    "reference": "ETSI TS 104 105 / O-RAN WG11 Logging",
    "phase": "P1",
    "description": "驗 O1 操作會產生可 grep 的稽核紀錄(session / RPC 事件)。",
}

MARKER = "probe-audit-marker"

ADMIN_EDIT = f"""<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
    <groups>
      <group><name>{MARKER}</name></group>
    </groups>
  </nacm>
</config>"""

READER_EDIT = ADMIN_EDIT  # will be rejected by NACM, still logged


def _exercise():
    """Run one admin edit + one reader edit to generate audit events."""
    from ncclient.operations.rpc import RPCError
    notes: list[str] = []

    with netconf_connect(*O1_ADMIN) as m:
        sid = m.session_id
        r = m.edit_config(target="running", config=ADMIN_EDIT)
        notes.append(f"admin session {sid} edit ok={r.ok}")

    try:
        with netconf_connect(*O1_READER) as m:
            sid = m.session_id
            try:
                m.edit_config(target="running", config=READER_EDIT)
                notes.append(f"reader session {sid} edit ok=True (unexpected)")
            except RPCError as e:
                notes.append(f"reader session {sid} edit denied tag={e.tag}")
    except Exception as e:
        notes.append(f"reader connect failed: {type(e).__name__}: {e}")

    return notes


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not netconf_port_open(O1_HOST, O1_PORT):
        findings.append(f"❓ {O1_HOST}:{O1_PORT} 未 listen")
        return finalize(META, Verdict("inconclusive", "endpoint 不可達", findings), ev)

    t0 = _t.time()
    try:
        notes = _exercise()
    except Exception as e:
        findings.append(f"❌ 觸發操作失敗: {type(e).__name__}: {e}")
        return finalize(META, Verdict("inconclusive", "無法觸發 audit 操作", findings), ev)

    findings.extend(notes)
    _t.sleep(1)  # give supervisord time to flush the log buffer

    log = docker_logs("smo-netconf", since="30s", tail=800)
    ev.save_text("smo-netconf.log", log)

    patterns = [
        ("session open",  r"new session|session.*created|SSH session",),
        ("edit-config",   r"edit-config|<edit-config",),
        ("nacm deny",     r"NACM|access.?denied|denied",),
    ]
    hits = {name: bool(re.search(rx, log, re.I)) for name, rx in patterns}
    for name, ok in hits.items():
        findings.append(f"{'✅' if ok else '❌'} audit 含 '{name}' 紀錄")

    if hits["session open"] and hits["edit-config"]:
        status = "pass"
        summary = "O1 audit 日誌含 session + RPC 事件"
    else:
        status = "fail"
        summary = "audit 日誌缺關鍵事件"
    findings.append(f"掃描時間窗: {int(_t.time()-t0)}s  log 長度: {len(log)}B")
    return finalize(META, Verdict(status, summary, findings), ev)
