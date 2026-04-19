"""TS 104 105 R1.2 — R1 OAuth 2.0 Bearer token 授權 (RFC 6749/6750).

rApp 呼叫 Non-RT RIC framework 之 R1 REST API 時,必須攜帶合法的 OAuth 2.0
Bearer token。本測試模擬 rApp 的四種行為並驗證 RIC framework 的授權結果。
"""
from __future__ import annotations

from tests.framework import (
    Evidence, Verdict, finalize,
    r1_port_open, r1_mint_jwt, r1_request,
    R1_HOST, R1_PORT,
)

META = {
    "id": "104105.r1.2",
    "title": "R1 OAuth 2.0 Bearer token 授權",
    "threat": "Non-RT RIC framework 未授權存取",
    "reference": "ETSI TS 104 105 / RFC 6749 / RFC 6750",
    "phase": "P1",
    "description": "rApp 呼叫 R1 API 需攜合法 JWT;缺/偽/過期/錯誤簽章一律 401。",
}

PATH = "/r1/v1/rapps"


def _expect(label: str, token, want: int) -> tuple[bool, str]:
    status, body, err = r1_request(PATH, token=token)
    return status == want, (
        f"{label}: status={status} err={err or '-'} body={(body or '')[:100]}  (want {want})"
    )


def run():
    ev = Evidence(META["id"])
    findings: list[str] = []

    if not r1_port_open():
        findings.append(f"❓ {R1_HOST}:{R1_PORT} 未 listen")
        return finalize(META, Verdict("inconclusive", "R1 endpoint 不可達", findings), ev)

    cases = [
        ("no-token",     None,                                             401),
        ("bad-sig",      r1_mint_jwt(sub="rogue", tamper_sig=True),        401),
        ("expired",      r1_mint_jwt(sub="stale", exp_delta=-60),          401),
        ("wrong-secret", r1_mint_jwt(sub="forged", secret=b"wrong"),       401),
        ("valid",        r1_mint_jwt(sub="qos-optimizer-rapp"),            200),
    ]

    ok_all = True
    for label, tok, want in cases:
        ok, d = _expect(label, tok, want)
        findings.append(f"{'✅' if ok else '❌'} {d}")
        if not ok: ok_all = False

    ev.save_text("oauth-probes.txt", "\n".join(findings))
    if ok_all:
        return finalize(META, Verdict("pass", "R1 OAuth Bearer 授權 OK", findings), ev)
    return finalize(META, Verdict("fail", "R1 OAuth Bearer 判斷有誤", findings), ev)
