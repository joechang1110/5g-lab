"""TS 104 105 O1.2 — NACM least-privilege access control (RFC 8341).

Managed-element 必須對 O1 操作做 role-based access control。NACM
(RFC 8341, YANG 模組 ietf-netconf-acm) 是 NETCONF 的標準 ACL 模型。

Lab 設定 (configs/smo/nacm.xml):
  - group `o1-admins` (user: netconf) — 全部操作 permit
  - group `o1-readers` (user: ro)     — 只 permit read,create/update/delete/exec 一律 deny
  - write-default=deny, exec-default=deny

Pass criteria:
  - admin 帳號可成功 edit-config
  - reader 帳號 edit-config 被拒,RPC error tag 為 'access-denied'
"""
from __future__ import annotations

from tests.framework import (
    Evidence, Verdict, finalize, netconf_connect,
    O1_HOST, O1_PORT, O1_ADMIN, O1_READER, netconf_port_open,
)

META = {
    "id": "104105.o1.2",
    "title": "O1 NACM 最小權限原則 (RFC 8341)",
    "threat": "O1 過度授權 / 特權濫用",
    "reference": "ETSI TS 104 105 / RFC 8341",
    "phase": "P1",
    "description": "以唯讀帳號嘗試 edit-config,應被 NACM 以 access-denied 拒絕。",
}

PROBE_EDIT = """<config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
  <nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
    <groups>
      <group>
        <name>probe-group-from-test</name>
      </group>
    </groups>
  </nacm>
</config>"""


def _try_edit(user: str, password: str) -> tuple[str, str]:
    """Return (result, detail). result in {'ok','denied','error'}."""
    try:
        from ncclient.operations.rpc import RPCError
    except ImportError as e:
        return "error", f"ncclient not installed: {e}"
    try:
        with netconf_connect(user, password) as m:
            try:
                r = m.edit_config(target="running", config=PROBE_EDIT)
                return ("ok" if r.ok else "error", str(r))
            except RPCError as e:
                detail = f"tag={e.tag} type={e.type} msg={(e.message or '').strip()}"
                return ("denied" if e.tag == "access-denied" else "error", detail)
    except Exception as e:
        return "error", f"{type(e).__name__}: {e}"


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not netconf_port_open(O1_HOST, O1_PORT):
        findings.append(f"❓ {O1_HOST}:{O1_PORT} 未 listen — smo-netconf 未啟動")
        return finalize(META, Verdict("inconclusive",
                                      "NETCONF endpoint 不可達", findings), ev)

    admin_user, admin_pw = O1_ADMIN
    ro_user, ro_pw = O1_READER

    admin_res, admin_detail = _try_edit(admin_user, admin_pw)
    ev.save_text("admin-edit.txt", f"user={admin_user}\nresult={admin_res}\n{admin_detail}\n")
    findings.append(f"admin ({admin_user}) edit-config: {admin_res} — {admin_detail[:120]}")

    ro_res, ro_detail = _try_edit(ro_user, ro_pw)
    ev.save_text("reader-edit.txt", f"user={ro_user}\nresult={ro_res}\n{ro_detail}\n")
    findings.append(f"reader ({ro_user}) edit-config: {ro_res} — {ro_detail[:120]}")

    if admin_res == "ok" and ro_res == "denied":
        findings.append("✅ NACM 生效:admin 可寫,reader 被 access-denied")
        return finalize(META, Verdict("pass", "NACM 最小權限 OK", findings), ev)
    if admin_res != "ok":
        findings.append("⚠️ admin 無法 edit — NACM policy 可能過度限縮,無法驗證最小權限")
        return finalize(META, Verdict("inconclusive",
                                      "admin edit 無法完成", findings), ev)
    findings.append("❌ reader 帳號竟可 edit-config — NACM 未正確限制")
    return finalize(META, Verdict("fail", "NACM 未阻擋唯讀帳號寫入", findings), ev)
