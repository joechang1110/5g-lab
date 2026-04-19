"""TS 104 105 A1.3 — A1 OAuth 2.0 Bearer token 授權 (RFC 6749/6750).

即使 TLS+mTLS 已建立,RIC 內部 API(A1 policy)仍應強制 OAuth 2.0 token
授權,以支援 rApp/xApp 的 scope 控管。

測試四種 client (皆使用合法 client cert):
  - 無 Authorization header        → 401
  - 錯誤簽章 JWT (tamper)          → 401
  - 過期 JWT (exp 在過去)          → 401
  - 合法 HS256 JWT                 → 200
"""
from __future__ import annotations

from tests.framework import (
    Evidence, Verdict, finalize,
    a1_port_open, a1_mint_jwt, a1_request,
    A1_HOST, A1_PORT,
)

META = {
    "id": "104105.a1.3",
    "title": "A1 OAuth 2.0 Bearer token 授權",
    "threat": "RIC 內部 API 未授權存取",
    "reference": "ETSI TS 104 105 / RFC 6749 / RFC 6750",
    "phase": "P1",
    "description": "rApp/xApp 呼叫 A1 policy API 需攜帶合法 JWT;缺/偽/過期一律 401。",
}

PATH = "/A1-P/v2/policytypes"


def _expect(label: str, token, expect_status: int) -> tuple[bool, str]:
    status, body, err = a1_request(PATH, token=token)
    detail = f"{label}: status={status} err={err or '-'} body={(body or '')[:100]}"
    return (status == expect_status), detail


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not a1_port_open():
        findings.append(f"❓ {A1_HOST}:{A1_PORT} 未 listen")
        return finalize(META, Verdict("inconclusive", "A1 endpoint 不可達", findings), ev)

    cases = [
        ("no-token",      None,                                             401),
        ("bad-sig",       a1_mint_jwt(sub="rogue-rapp", tamper_sig=True),   401),
        ("expired",       a1_mint_jwt(sub="stale-rapp", exp_delta=-60),     401),
        ("wrong-secret",  a1_mint_jwt(sub="forged-rapp", secret=b"wrong"),  401),
        ("valid",         a1_mint_jwt(sub="nonrt-ric-policymgmt"),          200),
    ]

    all_ok = True
    for label, tok, want in cases:
        ok, detail = _expect(label, tok, want)
        findings.append(f"{'✅' if ok else '❌'} {detail}  (want {want})")
        if not ok:
            all_ok = False

    ev.save_text("oauth-probes.txt", "\n".join(findings))

    if all_ok:
        return finalize(META, Verdict("pass", "A1 OAuth Bearer 授權 OK", findings), ev)
    return finalize(META, Verdict("fail", "A1 OAuth Bearer 判斷有誤", findings), ev)
