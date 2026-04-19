"""Registry of compliance tests for 5G (TAICS TS-0035 §6.1 / 3GPP TS 33.501)
and 4G (3GPP TS 33.401).

Fields per entry:
    env               "5g" | "4g"
    id                unique ID (5G: "6.1.x.x"; 4G: "4g.6.1.x.x")
    title             display title
    threat            threat category (TAICS language)
    reference         3GPP section
    phase             P1 observable, P2 active, P3 fuzzing, NA not applicable
    module            python module under tests/ (None = not implemented)
    applicable_dut    list of ["smallcell", "ue", "both"] — UI filters by this
    note              optional note

"applicable_dut" semantics:
  - smallcell : verifies the network side behaviour (gNB/eNB/AMF/MME/SMF)
  - ue        : verifies UE-side behaviour (accepts, enforces, refuses)
  - both      : the test exercises checks on both sides in one run
"""

CATALOG = [
    # =============== 5G (TAICS TS-0035 §6.1 / TS 33.501) ===============
    {"env": "5g", "id": "6.1.1.1", "title": "RRC 信令完整性保護",              "threat": "NR-Uu 竄改",      "reference": "TS 33.501 §6.4.3", "phase": "P1", "module": "t_6_1_1_1_rrc_integrity",     "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.1.2", "title": "RRC 信令完整性檢查失敗",          "threat": "NR-Uu 竄改",      "reference": "TS 33.501 §6.4.3", "phase": "P2", "module": "t_6_1_1_2_rrc_integ_fail",     "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.1.3", "title": "RRC 信令加密",                    "threat": "NR-Uu 竊聽",      "reference": "TS 33.501 §6.4.4", "phase": "P1", "module": "t_6_1_1_3_rrc_cipher",         "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.1.4", "title": "RRC 信令重播攻擊保護",            "threat": "NR-Uu 重播",      "reference": "TS 33.501 §6.4",   "phase": "P2", "module": "t_6_1_1_4_rrc_replay",         "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.2.1", "title": "UE/gNB 用戶平面完整性保護",        "threat": "NR-Uu 竄改",      "reference": "TS 33.501 §6.6.1", "phase": "P1", "module": "t_6_1_2_1_up_integrity",       "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.2.2", "title": "用戶平面完整性檢查失敗",          "threat": "NR-Uu 竄改",      "reference": "TS 33.501 §6.6",   "phase": "P2", "module": "t_6_1_2_2_up_integ_fail",      "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.2.3", "title": "UE/gNB 用戶平面加密",             "threat": "NR-Uu 竊聽",      "reference": "TS 33.501 §6.6.1", "phase": "P1", "module": "t_6_1_2_3_up_cipher",          "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.2.4", "title": "用戶平面重播攻擊保護",             "threat": "NR-Uu 重播",      "reference": "TS 33.501 §6.6",   "phase": "P2", "module": "t_6_1_2_4_up_replay",          "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.2.5", "title": "SMF 用戶平面加密策略",            "threat": "NR-Uu 竊聽",      "reference": "TS 33.501 §6.6.1", "phase": "P1", "module": "t_6_1_2_5_smf_cipher_policy",  "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.2.6", "title": "SMF 用戶平面完整性策略",          "threat": "NR-Uu 竄改",      "reference": "TS 33.501 §6.6.1", "phase": "P1", "module": "t_6_1_2_6_smf_integrity_policy","applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.3.1", "title": "gNB AS 加密/完整性演算法優先順序", "threat": "不良金鑰產生",    "reference": "TS 33.501 §6.7.3", "phase": "P1", "module": "t_6_1_3_1_as_algo",            "applicable_dut": ["smallcell", "ue"]},
    {"env": "5g", "id": "6.1.3.2", "title": "gNB 金鑰更新: PDCP 計數環繞",     "threat": "不良金鑰管理",    "reference": "TS 33.501 §6.7",   "phase": "P2", "module": "t_6_1_3_2_pdcp_counter_wrap",  "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.3.3", "title": "gNB 金鑰更新: DRB 識別碼重用",    "threat": "不良金鑰管理",    "reference": "TS 33.501 §6.7",   "phase": "P2", "module": "t_6_1_3_3_drb_id_reuse",       "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.3.4", "title": "雙連結 PDCP 計數環繞",           "threat": "不良金鑰管理",    "reference": "TS 33.501 §6.10",  "phase": "NA", "module": None, "note": "需 NSA EN-DC 商用 UE",   "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.3.5", "title": "雙連結 DRB 識別碼重用",          "threat": "不良金鑰管理",    "reference": "TS 33.501 §6.10",  "phase": "NA", "module": None, "note": "需 NSA EN-DC 商用 UE",   "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.4.1", "title": "Xn 交遞降階攻擊防護",             "threat": "NR-Uu",           "reference": "TS 33.501 §6.9",   "phase": "P2", "module": "t_6_1_4_1_xn_downgrade",       "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.4.2", "title": "Xn 交遞 AS 演算法選擇",           "threat": "NR-Uu",           "reference": "TS 33.501 §6.9",   "phase": "P2", "module": "t_6_1_4_2_xn_algo_sel",        "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.5.1", "title": "N2 機密性保護",                   "threat": "N2 竊聽",         "reference": "TS 33.501 §9.2",   "phase": "P1", "module": "t_6_1_5_1_n2_confidentiality", "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.5.2", "title": "N3 機密性保護",                   "threat": "N3 竊聽",         "reference": "TS 33.501 §9.3",   "phase": "P1", "module": "t_6_1_5_2_n3_confidentiality", "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.5.3", "title": "Xn 機密性保護",                   "threat": "Xn 竊聽",         "reference": "TS 33.501 §9.4",   "phase": "P1", "module": "t_6_1_5_3_xn_confidentiality", "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.5.4", "title": "N2 完整性保護",                   "threat": "N2 竄改",         "reference": "TS 33.501 §9.2",   "phase": "P1", "module": "t_6_1_5_4_n2_integrity",       "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.5.5", "title": "N3 完整性保護",                   "threat": "N3 竄改",         "reference": "TS 33.501 §9.3",   "phase": "P1", "module": "t_6_1_5_5_n3_integrity",       "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.5.6", "title": "Xn 完整性保護",                   "threat": "Xn 竄改",         "reference": "TS 33.501 §9.4",   "phase": "P1", "module": "t_6_1_5_6_xn_integrity",       "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.6.1", "title": "GTP-U 過濾功能測試",              "threat": "N3/Xn",           "reference": "TS 33.501 §9 / 29.281", "phase": "P2", "module": "t_6_1_6_1_gtpu_filter",      "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.6.2", "title": "N2 模糊測試",                     "threat": "N2",              "reference": "TS 33.501 §9.2",   "phase": "P3", "module": "t_6_1_6_2_n2_fuzz",            "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.6.3", "title": "N3 模糊測試",                     "threat": "N3",              "reference": "TS 33.501 §9.3",   "phase": "P3", "module": "t_6_1_6_3_n3_fuzz",            "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "6.1.6.4", "title": "Xn 模糊測試",                     "threat": "Xn",              "reference": "TS 33.501 §9.4",   "phase": "P3", "module": "t_6_1_6_4_xn_fuzz",            "applicable_dut": ["smallcell"]},

    # --- ETSI TS 104 105 / O-RAN WG11 — O1 介面 (SMO ↔ managed element, 含 Near-RT RIC) ---
    {"env": "5g", "id": "104105.o1.1", "title": "O1 NETCONF 傳輸安全 (SSH/TLS)",   "threat": "O1 管理面竊聽/竄改",  "reference": "TS 104 105 / RFC 6242",  "phase": "P1", "module": "t_ts104105_o1_1_netconf_transport",    "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.o1.2", "title": "O1 NACM 最小權限 (RFC 8341)",     "threat": "O1 過度授權",         "reference": "TS 104 105 / RFC 8341",  "phase": "P1", "module": "t_ts104105_o1_2_nacm_least_privilege", "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.o1.3", "title": "O1 管理操作稽核日誌",             "threat": "O1 無可追溯",         "reference": "TS 104 105",             "phase": "P1", "module": "t_ts104105_o1_3_audit_log",            "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.a1.1", "title": "A1 傳輸層強制 TLS 1.2/1.3",        "threat": "A1 管理面竊聽/降階",  "reference": "TS 104 105 / RFC 8446",  "phase": "P1", "module": "t_ts104105_a1_1_tls",                  "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.a1.2", "title": "A1 mTLS 雙向憑證認證",              "threat": "A1 身分偽冒",         "reference": "TS 104 105 / RFC 8446",  "phase": "P1", "module": "t_ts104105_a1_2_mtls",                 "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.a1.3", "title": "A1 OAuth 2.0 Bearer 授權",          "threat": "RIC 內部 API 未授權", "reference": "TS 104 105 / RFC 6749",  "phase": "P1", "module": "t_ts104105_a1_3_oauth",                "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.e2.1", "title": "E2 介面 DTLS / IPsec 傳輸保護",       "threat": "E2 信令竊聽/竄改",    "reference": "TS 104 105 / RFC 6083",  "phase": "P1", "module": "t_ts104105_e2_1_dtls",                 "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.e2.2", "title": "E2 介面授權控管 (演進中)",            "threat": "E2 未授權 xApp 存取", "reference": "TS 104 105 / O-RAN WG11","phase": "P1", "module": "t_ts104105_e2_2_authz",                "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.r1.1", "title": "R1 REST endpoint 強制 TLS 1.2/1.3",   "threat": "R1 rApp API 竊聽/降階","reference": "TS 104 105 / RFC 8446", "phase": "P1", "module": "t_ts104105_r1_1_tls",                  "applicable_dut": ["smallcell"]},
    {"env": "5g", "id": "104105.r1.2", "title": "R1 OAuth 2.0 Bearer 授權",             "threat": "Non-RT RIC framework 未授權","reference": "TS 104 105 / RFC 6749", "phase": "P1", "module": "t_ts104105_r1_2_oauth",         "applicable_dut": ["smallcell"]},

    # =============== 4G (3GPP TS 33.401) ===============
    {"env": "4g", "id": "4g.6.1.1.1", "title": "RRC 信令完整性保護 (EIA)",         "threat": "LTE-Uu 竄改",     "reference": "TS 33.401 §7.4",  "phase": "P1", "module": "t_4g_6_1_1_1_rrc_integrity",    "applicable_dut": ["smallcell", "ue"]},
    {"env": "4g", "id": "4g.6.1.1.3", "title": "RRC 信令加密 (EEA)",               "threat": "LTE-Uu 竊聽",     "reference": "TS 33.401 §7.4",  "phase": "P1", "module": "t_4g_6_1_1_3_rrc_cipher",       "applicable_dut": ["smallcell", "ue"]},
    {"env": "4g", "id": "4g.6.1.2.3", "title": "UE/eNB 用戶平面加密",              "threat": "LTE-Uu 竊聽",     "reference": "TS 33.401 §7.3",  "phase": "P1", "module": "t_4g_6_1_2_3_up_cipher",        "applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.2.1", "title": "UE/eNB 用戶平面完整性保護 (Rel-16+)", "threat": "LTE-Uu 竄改",  "reference": "TS 33.401 §7.3.1a","phase": "NA", "module": None, "note": "原 LTE 無 UP-IP,Rel-16 後加入,本 lab 版本未支援", "applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.3.1", "title": "MME AS 加密/完整性演算法優先順序",  "threat": "不良金鑰產生",    "reference": "TS 33.401 §5.1",  "phase": "P1", "module": "t_4g_6_1_3_1_as_algo",          "applicable_dut": ["smallcell", "ue"]},
    {"env": "4g", "id": "4g.6.1.5.1", "title": "S1-MME 機密性保護",                "threat": "S1-MME 竊聽",     "reference": "TS 33.401 §11",   "phase": "P1", "module": "t_4g_6_1_5_1_s1c_confidentiality","applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.5.2", "title": "S1-U 機密性保護",                  "threat": "S1-U 竊聽",       "reference": "TS 33.401 §12",   "phase": "P1", "module": "t_4g_6_1_5_2_s1u_confidentiality","applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.5.3", "title": "X2 機密性保護",                    "threat": "X2 竊聽",         "reference": "TS 33.401 §11",   "phase": "P1", "module": "t_4g_6_1_5_3_x2_confidentiality", "applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.5.4", "title": "S1-MME 完整性保護",                "threat": "S1-MME 竄改",     "reference": "TS 33.401 §11",   "phase": "P1", "module": "t_4g_6_1_5_4_s1c_integrity",    "applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.5.5", "title": "S1-U 完整性保護",                  "threat": "S1-U 竄改",       "reference": "TS 33.401 §12",   "phase": "P1", "module": "t_4g_6_1_5_5_s1u_integrity",    "applicable_dut": ["smallcell"]},
    {"env": "4g", "id": "4g.6.1.5.6", "title": "X2 完整性保護",                    "threat": "X2 竄改",         "reference": "TS 33.401 §11",   "phase": "P1", "module": "t_4g_6_1_5_6_x2_integrity",     "applicable_dut": ["smallcell"]},
]


def get(test_id: str) -> dict | None:
    for t in CATALOG:
        if t["id"] == test_id:
            return t
    return None


def implemented() -> list[dict]:
    return [t for t in CATALOG if t.get("module")]
