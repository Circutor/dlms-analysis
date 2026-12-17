--
-- Lua dissector for PRIME over UDP (gateway sniffer, port 7919)
--
-- The gateway (src/PRIME/Sniffer.c) writes every MAC PDU in a fake
-- Ethernet/IPv4/UDP packet: source 127.0.0.1 = sent by the base node,
-- 127.0.0.2 = received. PRIME 1.4 builds set bits 0x40 in byte 0.
--
-- Version 2.0 (2026-12-17)
--   * PRIME 1.4 PSH and TREF subheaders (TREF comes before the ARQ subheader)
--   * PRIME 1.3.6 ARQ subheader, negotiated in CON (no ARQ bit in the header)
--   * management messages (FU, PIB GET/SET) and 4-32 + DLMS tag on data
--   * CRC check (prime.crc_ok). SNA: preference, else the Ethernet source
--     address (gateway sniffer) or BCN.SNA of the captured beacons
-- Version 1.0 (2023-03-08): first version (Ticket #65)
--
-- Field layouts: PRIME 1.3.6 / 1.4 specifications and gateway/src/BN, src/BN14.
-- The primecap tool (Python) decodes the same captures with the same rules.

prime_proto = Proto("PRIME", "PRIME over UDP")

local F = {}      -- ProtoFields (a table: Lua allows 200 locals per chunk)

local PrimeHT = { [0] = "General PDU", [1] = "PNPDU", [2] = "BCN" }

local CTypes = { [1] = "REG", [2] = "CON", [3] = "PRO", [4] = "BSI", [5] = "FRA", [6] = "CFP",
                 [7] = "ALV", [8] = "MUL", [9] = "PRM", [10] = "SEC", [11] = "PCC" }

local DOType = { [0] = "UP", [1] = "DW" }

local EncNames = { [0] = "DBPSK", [1] = "DQPSK", [2] = "D8PSK", [4] = "DBPSK_CC",
                   [5] = "DQPSK_CC", [6] = "D8PSK_CC", [12] = "DBPSK_RC", [13] = "DQPSK_RC",
                   [15] = "Outdated" }

local ConTypes = { [0] = "NULL", [1] = "IPv4 AR", [2] = "IPv4", [3] = "4-32", [4] = "Management",
                   [5] = "IPv6 AR", [6] = "IPv6" }

local MgmtTypes = { [0] = "GET_REQ", [1] = "GET_RSP", [2] = "SET_REQ", [3] = "RESET_STATS",
                    [4] = "REBOOT", [5] = "FU", [6] = "ENH_PIB_REQ", [7] = "ENH_PIB_RSP" }

local FuTypes = { [0] = "FU_INIT_REQ", [1] = "FU_EXEC_REQ", [2] = "FU_CONFIRM_REQ",
                  [3] = "FU_STATE_REQ", [4] = "FU_KILL_REQ", [5] = "FU_STATE_RSP", [6] = "FU_DATA",
                  [7] = "FU_MISS_REQ", [8] = "FU_MISS_BITMAP", [9] = "FU_MISS_LIST",
                  [10] = "FU_INFO_REQ", [11] = "FU_INFO_RSP", [12] = "FU_CRC_REQ",
                  [13] = "FU_CRC_RSP" }

local FuStates = { [0] = "Idle", [1] = "Receiving", [2] = "Complete", [3] = "Countdown",
                   [4] = "Upgrade", [5] = "Exception" }

local FuExceptions = { [0] = "General", [1] = "Protocol", [2] = "CRC verification",
                       [3] = "Invalid image", [4] = "Signature verification",
                       [5] = "Safety time expired" }

local FuInfoIds = { [0] = "Manufacturer", [1] = "Model", [2] = "Firmware" }

local DlmsTags = {
	[0x0E] = "confirmedServiceError", [0x0F] = "data-notification",
	[0x60] = "AARQ", [0x61] = "AARE", [0x62] = "RLRQ", [0x63] = "RLRE",
	[0xC0] = "GET.req", [0xC1] = "SET.req", [0xC2] = "EVENT.ind", [0xC3] = "ACTION.req",
	[0xC4] = "GET.res", [0xC5] = "SET.res", [0xC7] = "ACTION.res",
	[0xC8] = "glo-GET.req", [0xC9] = "glo-SET.req", [0xCA] = "glo-EVENT.ind",
	[0xCB] = "glo-ACTION.req", [0xCC] = "glo-GET.res", [0xCD] = "glo-SET.res",
	[0xCF] = "glo-ACTION.res",
	[0xD0] = "ded-GET.req", [0xD1] = "ded-SET.req", [0xD2] = "ded-EVENT.ind",
	[0xD3] = "ded-ACTION.req", [0xD4] = "ded-GET.res", [0xD5] = "ded-SET.res",
	[0xD7] = "ded-ACTION.res", [0xD8] = "exception-response",
	[0xDB] = "general-glo-ciphering", [0xDC] = "general-ded-ciphering",
	[0xDD] = "general-ciphering", [0xE0] = "general-block-transfer",
}

local SARType = { [0] = "First segment", [1] = "Intermediate segment", [2] = "Last segment",
                  [3] = "Last segment with CRC" }

local Cl432Controls = { [0x90] = "DATA", [0x80] = "DATA", [0xB0] = "BRD", [0xA0] = "BRD",
                        [0xE0] = "RSP" }

-- Preferences
prime_proto.prefs.sna = Pref.string("SNA", "",
	"Subnetwork address (base node EUI-48) used for the CRC check, e.g. 02:80:e1:31:e2:93. " ..
	"Empty: the Ethernet source address written by the gateway sniffer, or BCN.SNA of the captured beacons.")
prime_proto.prefs.arq136 = Pref.enum("PRIME 1.3.6 ARQ", 0,
	"ARQ subheader on 1.3.6 data connections whose CON packet was not captured",
	{ { 1, "Guess from the frames", 0 }, { 2, "Always", 1 }, { 3, "Never", 2 } }, false)

-- Generic MAC Header fields
F.HDR          = ProtoField.bytes("prime.hdr", "Generic MAC Header")
F.HT           = ProtoField.uint8("prime.ht", "HT", base.DEC, PrimeHT)
F.HDR_RESERVED = ProtoField.uint8("prime.hdr_reserved", "Reserved", base.DEC)
F.HDR_DO       = ProtoField.uint8("prime.hdr_do", "DO", base.DEC, DOType)
F.HDR_LEVEL    = ProtoField.uint8("prime.hdr_level", "LEVEL", base.DEC)
F.HDR_HCS      = ProtoField.uint8("prime.hdr_hcs", "HCS", base.HEX)
F.VERSION      = ProtoField.string("prime.version", "PRIME version")

F.ControlData  = ProtoField.bytes("prime.data", "Control Data", base.NONE)
F.CPCS_DATA    = ProtoField.bytes("prime.cpcs_data", "CPCS data", base.NONE)
F.CRC          = ProtoField.uint32("prime.crc", "CRC", base.HEX)
F.CRC_OK       = ProtoField.uint8("prime.crc_ok", "CRC OK", base.DEC)

-- PKT fields
F.PKT          = ProtoField.bytes("prime.pkt", "Packet Header")
F.PKT_RESERVED = ProtoField.uint8("prime.pkt_reserved", "Reserved", base.DEC)
F.PKT_NAD      = ProtoField.uint8("prime.pkt_nad", "NAD", base.DEC)
F.PKT_PRIO     = ProtoField.uint8("prime.pkt_prio", "PRIO", base.DEC)
F.PKT_C        = ProtoField.uint8("prime.pkt_c", "C", base.DEC)
F.PKT_LCID     = ProtoField.uint16("prime.pkt_lcid", "LCID", base.DEC)
F.PKT_CTYPE    = ProtoField.uint16("prime.pkt_ctype", "CTYPE", base.DEC, CTypes)
F.PKT_SID      = ProtoField.uint8("prime.pkt_sid", "SID", base.DEC)
F.PKT_LNID     = ProtoField.uint16("prime.pkt_lnid", "LNID", base.DEC)
F.PKT_SPAD     = ProtoField.uint8("prime.pkt_spad", "SPAD", base.DEC)
F.PKT_LEN      = ProtoField.uint16("prime.pkt_len", "LEN", base.DEC)
F.PKT_RM       = ProtoField.uint8("prime.pkt_rm", "RM", base.DEC)
F.PKT_TREF     = ProtoField.uint8("prime.pkt_tref", "TREF", base.DEC)
F.PKT_ARQ      = ProtoField.uint8("prime.pkt_arq", "ARQ", base.DEC)
F.PKT_PSH      = ProtoField.uint8("prime.pkt_psh", "PSH", base.DEC)

-- PSH (security) subheader, 1.4
F.PSH_HDR      = ProtoField.bytes("prime.psh", "Security Subheader")
F.PSH_ENC      = ProtoField.uint8("prime.psh_enc", "ENC", base.DEC)
F.PSH_KEY      = ProtoField.uint8("prime.psh_key", "KEY", base.DEC)
F.PSH_LNID_P   = ProtoField.uint8("prime.psh_lnid_p", "LNID_P", base.DEC)
F.PSH_CNT      = ProtoField.uint32("prime.psh_cnt", "CNT", base.DEC)
F.PSH_LNID     = ProtoField.uint16("prime.psh_lnid", "LNID", base.DEC)

-- TREF subheader, 1.4
F.TREF_HDR     = ProtoField.bytes("prime.tref", "TREF Subheader")
F.TREF_SEQ     = ProtoField.uint8("prime.tref_seq", "SEQ", base.DEC)
F.TREF_TIME    = ProtoField.int32("prime.tref_time", "TIME (10 us)", base.DEC)

-- ARQ subheader fields
F.ARQ_HDR      = ProtoField.bytes("prime.arq", "ARQ Subheader")
F.ARQ_SOURCE   = ProtoField.string("prime.arq_source", "ARQ known from")
F.ARQ_M        = ProtoField.uint8("prime.arq_m", "M", base.DEC)
F.ARQ_FLUSH    = ProtoField.uint8("prime.arq_flush", "FLUSH", base.DEC)
F.ARQ_PKTID    = ProtoField.uint8("prime.arq_pktid", "PKTID", base.DEC)
F.ARQ_ACKID    = ProtoField.uint8("prime.arq_ackid", "ACKID", base.DEC)
F.ARQ_WINSIZE  = ProtoField.uint8("prime.arq_winsize", "WINSIZE", base.DEC)
F.ARQ_NACKID   = ProtoField.uint8("prime.arq_nackid", "NACKID", base.DEC)

-- SAR header fields
F.SAR_HDR      = ProtoField.bytes("prime.sar", "SAR Header")
F.SAR_TYPE     = ProtoField.uint8("prime.sar_type", "TYPE", base.DEC, SARType)
F.SAR_NSEGS    = ProtoField.uint8("prime.sar_nsegs", "NSEGS-1", base.DEC)
F.SAR_SEQ      = ProtoField.uint8("prime.sar_seq", "SEQ", base.DEC)
F.SAR_CRC      = ProtoField.uint32("prime.sar_crc", "SAR CRC", base.HEX)

-- Management (NULL SSCS) fields
F.MGMT         = ProtoField.bytes("prime.mgmt", "Management message")
F.MGMT_LEN     = ProtoField.uint16("prime.mgmt_len", "MGMT.LEN", base.DEC)
F.MGMT_TYPE    = ProtoField.uint8("prime.mgmt_type", "MGMT.TYPE", base.DEC, MgmtTypes)
F.FU_TYPE      = ProtoField.uint8("prime.fu_type", "FU type", base.DEC, FuTypes)
F.FU_VERSION   = ProtoField.uint8("prime.fu_version", "Version", base.DEC)
F.FU_PAGE_SIZE = ProtoField.uint16("prime.fu_page_size", "PageSize", base.DEC)
F.FU_IMG_SIZE  = ProtoField.uint32("prime.fu_image_size", "ImageSize", base.DEC)
F.FU_CRC       = ProtoField.uint32("prime.fu_crc", "CRC", base.HEX)
F.FU_SIGN_ALG  = ProtoField.uint8("prime.fu_sign_algo", "Signature algorithm", base.DEC)
F.FU_SIGN_LEN  = ProtoField.uint8("prime.fu_sign_len", "Signature length", base.DEC)
F.FU_RESTART   = ProtoField.uint16("prime.fu_restart_timer", "RestartTimer (s)", base.DEC)
F.FU_SAFETY    = ProtoField.uint16("prime.fu_safety_timer", "SafetyTimer (s)", base.DEC)
F.FU_STATE     = ProtoField.uint8("prime.fu_state", "State", base.DEC, FuStates)
F.FU_RECEIVED  = ProtoField.uint32("prime.fu_received", "Received pages", base.DEC)
F.FU_EXC_PERM  = ProtoField.uint8("prime.fu_exc_permanent", "Exception permanent", base.DEC)
F.FU_EXC_CODE  = ProtoField.uint8("prime.fu_exc_code", "Exception code", base.DEC, FuExceptions)
F.FU_EXC_VEND  = ProtoField.uint8("prime.fu_exc_vendor", "Manufacturer code", base.HEX)
F.FU_PAGE      = ProtoField.uint32("prime.fu_page", "PageIndex", base.DEC)
F.FU_INFO      = ProtoField.string("prime.fu_info", "Info")
F.PIB_ATTR     = ProtoField.uint16("prime.pib_attr", "PIB attribute", base.HEX)
F.PIB_INDEX    = ProtoField.uint8("prime.pib_index", "Index", base.DEC)
F.PIB_VALUE    = ProtoField.bytes("prime.pib_value", "Value")
F.PIB_NEXT     = ProtoField.uint8("prime.pib_next", "Next", base.DEC)

-- 4-32 and DLMS
F.CL432        = ProtoField.bytes("prime.cl432", "4-32 SSCS header")
F.CL432_CTL    = ProtoField.uint8("prime.cl432_control", "Control", base.HEX)
F.CL432_DSAP   = ProtoField.uint8("prime.cl432_dsap", "DSAP", base.DEC)
F.CL432_SSAP   = ProtoField.uint8("prime.cl432_ssap", "SSAP", base.DEC)
F.DLMS_TAG     = ProtoField.uint8("prime.dlms_tag", "DLMS APDU", base.HEX, DlmsTags)
F.DLMS_DATA    = ProtoField.bytes("prime.dlms_data", "DLMS APDU (first segment)")

-- PNH (PNPDU) fields
F.PNH          = ProtoField.bytes("prime.pnh", "PNPDU Header")
F.PNH_RESERVED = ProtoField.uint8("prime.pnh_reserved", "Reserved", base.DEC)
F.PNH_VER      = ProtoField.uint8("prime.pnh_ver", "PNH_VER", base.DEC)
F.PNH_CAP_R    = ProtoField.uint8("prime.pnh_cap_r", "CAP_R", base.DEC)
F.PNH_CAP_BC   = ProtoField.uint8("prime.pnh_cap_bc", "CAP_BC", base.DEC)
F.SNA          = ProtoField.string("prime.sna", "SNA")
F.PNA          = ProtoField.string("prime.pna", "PNA")

-- BCN (Beacon PDU) fields
F.BCN          = ProtoField.bytes("prime.bcn", "Beacon PDU")
F.BCN_RESERVED = ProtoField.uint8("prime.bcn_reserved", "Reserved", base.DEC)
F.BCN_CSMA     = ProtoField.uint8("prime.bcn_csma", "CSMA", base.DEC)
F.BCN_POS      = ProtoField.uint8("prime.bcn_pos", "POS", base.DEC)
F.BCN_FRA_LEN  = ProtoField.uint8("prime.bcn_fra_len", "FRA_LEN", base.DEC)
F.BCN_PHYBC    = ProtoField.uint8("prime.bcn_phybc", "PHYBC", base.DEC)
F.BCN_MACBC    = ProtoField.uint8("prime.bcn_macbc", "MACBC", base.DEC)
F.BCN_COST     = ProtoField.uint8("prime.bcn_cost", "COST", base.DEC)
F.BCN_QLTY     = ProtoField.uint8("prime.bcn_qlty", "QLTY", base.DEC)
F.BCN_CNT      = ProtoField.uint8("prime.bcn_cnt", "CNT", base.DEC)
F.BCN_SLT      = ProtoField.uint8("prime.bcn_slt", "SLT", base.DEC)
F.BCN_CFP      = ProtoField.uint16("prime.bcn_cfp", "CFP", base.DEC)
F.BCN_UPCOST   = ProtoField.uint8("prime.bcn_upcost", "UPCOST", base.DEC)
F.BCN_DNCOST   = ProtoField.uint8("prime.bcn_dncost", "DNCOST", base.DEC)
F.BCN_FRQ      = ProtoField.uint8("prime.bcn_frq", "FRQ", base.DEC)
F.BCN_SEQ      = ProtoField.uint8("prime.bcn_seq", "SEQ", base.DEC)

-- PRO fields
F.PRO_HDR     = ProtoField.bytes("prime.pro", "PRO Control Data")
F.PRO_N       = ProtoField.uint8("prime.pro_n", "N", base.DEC)
F.PRO_RQ      = ProtoField.uint8("prime.pro_rq", "RQ", base.DEC)
F.PRO_TIME    = ProtoField.uint8("prime.pro_time", "TIME", base.DEC)
F.PRO_FRQ     = ProtoField.uint8("prime.pro_frq", "FRQ", base.DEC)
F.PRO_SEQ     = ProtoField.uint8("prime.pro_seq", "SEQ", base.DEC)
F.PRO_NSID    = ProtoField.uint8("prime.pro_nsid", "NSID", base.DEC)
F.PRO_BCN_POS = ProtoField.uint8("prime.pro_bcn_pos", "BCN_POS", base.DEC)
F.PRO_ACK_F   = ProtoField.uint8("prime.pro_ack", "ACK", base.DEC)
F.PRO_DS      = ProtoField.uint8("prime.pro_ds", "DS", base.DEC)
F.PRO_MOD     = ProtoField.uint8("prime.pro_mod", "MOD", base.DEC)
F.PRO_PN_BC   = ProtoField.uint8("prime.pro_pn_bc", "PN_BC", base.DEC)
F.PRO_PN_R    = ProtoField.uint8("prime.pro_pn_r", "PN_R", base.DEC)
F.PRO_SWC_DC  = ProtoField.uint8("prime.pro_swc_dc", "SWC_DC", base.DEC)
F.PRO_SWC_ARQ = ProtoField.uint8("prime.pro_swc_arq", "SWC_ARQ", base.DEC)
F.PRO_PNA     = ProtoField.string("prime.pro_pna", "PNA")
F.PRO_COST    = ProtoField.uint8("prime.pro_cost", "COST", base.DEC)
F.PRO_SWC_MC  = ProtoField.uint8("prime.pro_swc_mc", "SWC_MC", base.DEC)
F.PRO_SWC_PRM = ProtoField.uint8("prime.pro_swc_prm", "SWC_PRM", base.DEC)
F.PRO_UPCOST  = ProtoField.uint8("prime.pro_upcost", "UPCOST", base.DEC)
F.PRO_DNCOST  = ProtoField.uint8("prime.pro_dncost", "DNCOST", base.DEC)

-- CON fields
F.CON_HDR    = ProtoField.bytes("prime.con", "CON Control Data")
F.CON_N      = ProtoField.uint8("prime.con_n", "N", base.DEC)
F.CON_D      = ProtoField.uint8("prime.con_d", "D", base.DEC)
F.CON_ARQ    = ProtoField.uint8("prime.con_arq", "ARQ", base.DEC)
F.CON_E      = ProtoField.uint8("prime.con_e", "E", base.DEC)
F.CON_LCID   = ProtoField.uint16("prime.con_lcid", "CON.LCID", base.DEC)
F.CON_EUI48  = ProtoField.string("prime.con_eui48", "EUI-48")
F.CON_DCLCID = ProtoField.uint16("prime.con_dclcid", "DCLCID", base.DEC)
F.CON_DCNAD  = ProtoField.uint8("prime.con_dcnad", "DCNAD", base.DEC)
F.CON_DCLNID = ProtoField.uint16("prime.con_dclnid", "DCLNID", base.DEC)
F.CON_DSSID  = ProtoField.uint8("prime.con_dssid", "DSSID", base.DEC)
F.CON_DCSID  = ProtoField.uint8("prime.con_dcsid", "DCSID", base.DEC)
F.CON_TYPE   = ProtoField.uint8("prime.con_type", "TYPE", base.DEC, ConTypes)
F.CON_DLEN   = ProtoField.uint8("prime.con_dlen", "DLEN", base.DEC)
F.CON_DATA   = ProtoField.bytes("prime.con_data", "DATA")
F.CON_DATA_TXT = ProtoField.string("prime.con_data_txt", "DATA (text)")

-- REG fields
F.REG_HDR     = ProtoField.bytes("prime.reg", "REG Control Data")
F.REG_N       = ProtoField.uint8("prime.reg_n", "N", base.DEC)
F.REG_R       = ProtoField.uint8("prime.reg_r", "R", base.DEC)
F.REG_SPC     = ProtoField.uint8("prime.reg_spc", "SPC", base.DEC)
F.REG_CAP_SW  = ProtoField.uint8("prime.reg_cap_sw", "CAP_SW", base.DEC)
F.REG_CAP_PA  = ProtoField.uint8("prime.reg_cap_pa", "CAP_PA", base.DEC)
F.REG_CAP_CFP = ProtoField.uint8("prime.reg_cap_cfp", "CAP_CFP", base.DEC)
F.REG_CAP_DC  = ProtoField.uint8("prime.reg_cap_dc", "CAP_DC", base.DEC)
F.REG_CAP_ARQ = ProtoField.uint8("prime.reg_cap_arq", "CAP_ARQ", base.DEC)
F.REG_TIME    = ProtoField.uint8("prime.reg_time", "TIME", base.DEC)
F.REG_EUI48   = ProtoField.string("prime.reg_eui48", "EUI-48")
F.REG_CAP_MC  = ProtoField.uint8("prime.reg_cap_mc", "CAP_MC", base.DEC)
F.REG_CAP_PRM = ProtoField.uint8("prime.reg_cap_prm", "CAP_PRM", base.DEC)
F.REG_SNK     = ProtoField.bytes("prime.reg_snk", "SNK")
F.REG_AUK     = ProtoField.bytes("prime.reg_auk", "AUK")
F.REG_CAP_R   = ProtoField.uint8("prime.reg_cap_r", "CAP_R", base.DEC)
F.REG_CAP_BC  = ProtoField.uint8("prime.reg_cap_bc", "CAP_BC", base.DEC)
F.REG_ALV_F   = ProtoField.uint8("prime.reg_alv_f", "ALV_F", base.DEC)
F.REG_RM_F    = ProtoField.uint8("prime.reg_rm_f", "RM_F", base.DEC)
F.REG_SAR_SIZE = ProtoField.uint8("prime.reg_sar_size", "SAR_SIZE", base.DEC)
F.REG_CNT     = ProtoField.bytes("prime.reg_cnt", "CNT")
F.REG_SWK     = ProtoField.bytes("prime.reg_swk", "SWK")
F.REG_WK      = ProtoField.bytes("prime.reg_wk", "WK")

-- ALV fields
F.ALV           = ProtoField.bytes("prime.alv", "ALV Control Data", base.NONE)
F.ALV_RXCNT     = ProtoField.uint8("prime.alv_rxcnt", "RXCNT", base.DEC)
F.ALV_TXCNT     = ProtoField.uint8("prime.alv_txcnt", "TXCNT", base.DEC)
F.ALV_SSID      = ProtoField.uint8("prime.alv_ssid", "SSID", base.DEC)
F.ALV_TIME      = ProtoField.uint8("prime.alv_time", "TIME", base.DEC)
F.ALV_R         = ProtoField.uint8("prime.alv_r", "R", base.DEC)
F.ALV_RTL       = ProtoField.uint8("prime.alv_rtl", "RTL", base.DEC)
F.ALV_MIN_LEVEL = ProtoField.uint8("prime.alv_min_level", "MIN_LEVEL", base.DEC)
F.ALV_TX_SEQ    = ProtoField.uint8("prime.alv_tx_seq", "TX_SEQ", base.DEC)
F.ALV_RX_ENC    = ProtoField.uint8("prime.alv_rx_enc", "RX_ENC", base.DEC, EncNames)
F.ALV_RX_SNR    = ProtoField.uint8("prime.alv_rx_snr", "RX_SNR", base.DEC)
F.ALV_RX_POW    = ProtoField.uint8("prime.alv_rx_pow", "RX_POW", base.DEC)
F.ALV_V_LD      = ProtoField.uint8("prime.alv_v_ld", "V_LD", base.DEC)
F.ALV_REP_D     = ProtoField.uint8("prime.alv_rep_d", "REP_D", base.DEC)
F.ALV_V_LU      = ProtoField.uint8("prime.alv_v_lu", "V_LU", base.DEC)
F.ALV_REP_U     = ProtoField.uint8("prime.alv_rep_u", "REP_U", base.DEC)

-- BSI fields
F.BSI_HDR = ProtoField.bytes("prime.bsi", "BSI Control Data")
F.BSI_FRQ = ProtoField.uint8("prime.bsi_frq", "FRQ", base.DEC)
F.BSI_SLT = ProtoField.uint8("prime.bsi_slt", "SLT", base.DEC)
F.BSI_SEQ = ProtoField.uint8("prime.bsi_seq", "SEQ", base.DEC)

local FRAType = { [0] = "BCN_IND", [1] = "CFP_IND" }

-- FRA fields
F.FRA_HDR      = ProtoField.bytes("prime.fra", "FRA Control Data")
F.FRA_TYP      = ProtoField.uint8("prime.fra_typ", "TYP", base.DEC, FRAType)
F.FRA_LEN      = ProtoField.uint8("prime.fra_len", "LEN", base.DEC)
F.FRA_PHYBC    = ProtoField.uint8("prime.fra_phybc", "PHYBC", base.DEC)
F.FRA_CFP      = ProtoField.uint16("prime.fra_cfp", "CFP", base.DEC)
F.FRA_SEQ      = ProtoField.uint8("prime.fra_seq", "SEQ", base.DEC)
F.FRA_BCN      = ProtoField.uint8("prime.fra_bcn", "BCN", base.DEC)
F.FRA_RESERVED = ProtoField.uint8("prime.fra_reserved", "Reserved", base.DEC)

-- PRM fields
F.PRM_HDR = ProtoField.bytes("prime.prm", "PRM Control Data")
F.PRM_R   = ProtoField.uint8("prime.prm_r", "R", base.DEC)
F.PRM_N   = ProtoField.uint8("prime.prm_n", "N", base.DEC)
F.PRM_SNR = ProtoField.uint8("prime.prm_snr", "SNR", base.DEC)


do
	local list = {}
	for _, v in pairs(F) do list[#list + 1] = v end
	prime_proto.fields = list
end

local ef_bad_crc = ProtoExpert.new("prime.bad_crc", "Bad CRC", expert.group.CHECKSUM, expert.severity.WARN)
local ef_arq_guess = ProtoExpert.new("prime.arq_guessed",
	"1.3.6 ARQ guessed (CON of this connection not captured)", expert.group.ASSUMPTION, expert.severity.NOTE)
prime_proto.experts = { ef_bad_crc, ef_arq_guess }

local f_eth_src = Field.new("eth.src")

-- Per-capture state. Wireshark dissects every frame in order on the first
-- pass (pinfo.visited false); the decisions are stored per frame number so
-- that later random access gives the same result.
local conn_tbl = {}     -- "lnid:lcid" -> { arq, ctype, from_con, w, wo }
local frame_tbl = {}    -- frame number -> { arq, arq_src, proto }
local sna_tbl = {}      -- SNA candidates: { ba, hex, src, ok } (ok = GPDUs it validated)
local sna_last = nil    -- candidate that validated the last GPDU

function prime_proto.init()
	conn_tbl = {}
	frame_tbl = {}
	sna_tbl = {}
	sna_last = nil
end

-- ---------------------------------------------------------------------------
-- helpers

local function format_mac(range)
	return string.format("%02x:%02x:%02x:%02x:%02x:%02x", range(0,1):uint(), range(1,1):uint(),
		range(2,1):uint(), range(3,1):uint(), range(4,1):uint(), range(5,1):uint())
end

local function extract_bits(range, bit_offset, bit_length)
	local value = 0
	for index = 0, bit_length - 1 do
		local absolute_bit = bit_offset + index
		local byte_index = math.floor(absolute_bit / 8)
		local bit_index = 7 - (absolute_bit % 8)
		local bit_value = bit.band(range(byte_index,1):uint(), bit.lshift(1, bit_index))
		if bit_value ~= 0 then
			value = value * 2 + 1
		else
			value = value * 2
		end
	end
	return value
end

local function printable(range)
	local s = range:string()
	s = s:gsub("%z+$", "")
	if #s > 0 and not s:find("[^\32-\126]") then
		return s
	end
	return nil
end

local CRC_T = {}
for i = 0, 255 do
	local c = bit.lshift(i, 24)
	for _ = 1, 8 do
		if bit.band(c, 0x80000000) ~= 0 then
			c = bit.bxor(bit.lshift(c, 1), 0x04C11DB7)
		else
			c = bit.lshift(c, 1)
		end
	end
	CRC_T[i] = c
end

local function crc32_bytes(c, ba, first, last, mask_first)
	for i = first, last do
		local b = ba:get_index(i)
		if mask_first and i == first then b = bit.band(b, 0x3F) end
		c = bit.bxor(bit.lshift(c, 8), CRC_T[bit.band(bit.bxor(bit.rshift(c, 24), b), 0xFF)])
	end
	return c
end

local function parse_sna_pref()
	local s = prime_proto.prefs.sna
	if s == nil or s == "" then return nil end
	s = s:gsub("[^%x]", "")
	if #s ~= 12 then return nil end
	return ByteArray.new(s)
end

local function add_sna(ba, src)
	local hex = tostring(ba)
	for _, c in ipairs(sna_tbl) do
		if c.hex == hex then return c end
	end
	local c = { ba = ba, hex = hex, src = src, ok = 0 }
	sna_tbl[#sna_tbl + 1] = c
	return c
end

local function crc_with_sna(sna, ba, n)
	local c = crc32_bytes(0, sna, 0, 5, false)
	c = crc32_bytes(c, ba, 0, n - 5, true)
	return c
end

-- GPDU CRC: the SNA is not in the frame. The gateway sniffer writes it as the
-- Ethernet source address; other sniffers do not, so the SNA announced in the
-- beacons (BCN.SNA) is tried too. Returns ok (true/false/nil = unknown), candidate.
local function check_gpdu_crc(buffer, ba, n)
	local want = bit.tobit(buffer(n - 4, 4):uint())
	local pref = parse_sna_pref()
	if pref then
		return bit.tobit(crc_with_sna(pref, ba, n)) == want, { hex = tostring(pref), src = "preference" }
	end
	local fi = f_eth_src()
	if fi then add_sna(fi.range:bytes(), "Ethernet source") end
	if sna_last and bit.tobit(crc_with_sna(sna_last.ba, ba, n)) == want then
		sna_last.ok = sna_last.ok + 1
		return true, sna_last
	end
	local confirmed = false
	for _, c in ipairs(sna_tbl) do
		if c ~= sna_last and bit.tobit(crc_with_sna(c.ba, ba, n)) == want then
			c.ok = c.ok + 1
			sna_last = c
			return true, c
		end
		confirmed = confirmed or c.ok > 0
	end
	-- bad only once some SNA has validated a frame of this capture
	if confirmed then return false, nil end
	return nil, nil
end

-- true / false, or nil if the SNA is unknown; second value: SNA candidate used
local function check_crc(buffer, ht)
	local n = buffer:len()
	local ba = buffer:bytes()
	if ht == 1 then
		if n < 14 then return false end
		local c = 0
		for i = 0, 12 do
			local b = ba:get_index(i)
			if i == 0 then b = bit.band(b, 0x3F) end
			c = bit.bxor(c, b)
			for _ = 1, 8 do
				if bit.band(c, 0x80) ~= 0 then
					c = bit.band(bit.bxor(bit.lshift(c, 1), 0x07), 0xFF)
				else
					c = bit.band(bit.lshift(c, 1), 0xFF)
				end
			end
		end
		return c == ba:get_index(13)
	end
	if n < 5 then return false end
	if ht == 0 then return check_gpdu_crc(buffer, ba, n) end
	local c = crc32_bytes(0, ba, 0, n - 5, true)
	return bit.tobit(c) == bit.tobit(buffer(n - 4, 4):uint())
end

-- ARQ subheader length starting at off (bounded by stop, exclusive)
local function arq_len(buffer, off, stop)
	local o = off
	local m = bit.rshift(buffer(o, 1):uint(), 7)
	o = o + 1
	while m == 1 and o < stop do
		m = bit.rshift(buffer(o, 1):uint(), 7)
		o = o + 1
	end
	return o - off
end

local function looks_like_432(buffer, off, stop)
	if stop - off < 3 then return false end
	local c = buffer(off, 1):uint()
	return Cl432Controls[c] ~= nil or (c >= 0xC0 and c <= 0xD7)
end

local function looks_like_mgmt(buffer, off, stop, complete)
	if stop - off < 2 then return false end
	local b0, b1 = buffer(off, 1):uint(), buffer(off + 1, 1):uint()
	local mlen = b0 * 4 + bit.rshift(b1, 6)
	local mtype = bit.band(b1, 0x3F)
	if not (MgmtTypes[mtype] or mtype >= 0x10) then return false end
	if complete then return mlen == stop - off - 2 end
	return mlen >= stop - off - 2
end

-- plausible CPCS start (SAR header + 4-32 or management) at off
local function plausible_sdu(buffer, off, stop)
	if off >= stop then return false end
	local s = buffer(off, 1):uint()
	if bit.rshift(s, 6) ~= 0 then return false end
	return looks_like_432(buffer, off + 1, stop) or
		looks_like_mgmt(buffer, off + 1, stop, bit.band(s, 0x3F) == 0)
end

-- votes (with ARQ, without ARQ) for a 1.3.6 data payload
local function arq136_votes(buffer, off, stop)
	if off >= stop then return 0, 0 end
	local w, wo = 0, 0
	local l = arq_len(buffer, off, stop)
	if off + l >= stop then
		w = w + 2                      -- ack-only frame: valid only with ARQ
	elseif plausible_sdu(buffer, off + l, stop) then
		w = w + 1
	end
	if plausible_sdu(buffer, off, stop) then wo = wo + 1 end
	return w, wo
end

-- ---------------------------------------------------------------------------
-- PNPDU and beacon

local function dissect_pnpdu(buffer, pinfo, t_prime)
	local frame_len = buffer:len()
	if frame_len < 14 then
		pinfo.cols['info'] = "PNPDU (truncated)"
		return
	end
	local ver = extract_bits(buffer(0,1), 0, 2)
	local prime_ht = extract_bits(buffer(0,1), 2, 2)
	local sna = format_mac(buffer(1,6))
	local pna = format_mac(buffer(7,6))
	local t_pnh = t_prime:add(F.PNH, buffer(0,14))
	t_pnh:add(F.HT, buffer(0,1), prime_ht)
	if ver == 0 then
		t_pnh:add(F.PNH_RESERVED, buffer(0,1), extract_bits(buffer(0,1), 4, 4))
		pinfo.cols['info'] = "PNPDU SNA=" .. sna .. ", PNA=" .. pna
	else
		local pnh_ver = extract_bits(buffer(0,1), 4, 2)
		local cap_r = extract_bits(buffer(0,1), 6, 1)
		local cap_bc = extract_bits(buffer(0,1), 7, 1)
		t_pnh:add(F.PNH_VER, buffer(0,1), pnh_ver)
		t_pnh:add(F.PNH_CAP_R, buffer(0,1), cap_r)
		t_pnh:add(F.PNH_CAP_BC, buffer(0,1), cap_bc)
		pinfo.cols['info'] = "PNPDU VER=" .. pnh_ver .. ", CAP_R=" .. cap_r .. ", CAP_BC=" .. cap_bc ..
			", SNA=" .. sna .. ", PNA=" .. pna
	end
	t_pnh:add(F.SNA, buffer(1,6), sna)
	t_pnh:add(F.PNA, buffer(7,6), pna)
	t_pnh:add(F.HDR_HCS, buffer(13,1))
end

local function dissect_bcn(buffer, pinfo, t_prime)
	local frame_len = buffer:len()
	if frame_len < 18 then
		pinfo.cols['info'] = "BCN (truncated)"
		return
	end
	local ver = extract_bits(buffer(0,1), 0, 2)
	local prime_ht = extract_bits(buffer(0,1), 2, 2)
	local t_bcn = t_prime:add(F.BCN, buffer(0,18))
	t_bcn:add(F.HT, buffer(0,1), prime_ht)
	if ver == 0 then
		-- 1.3.6: Unused(2) HT(2) Res(1) QLTY(3) | SID | CNT(3) SLT(3) CFP(10) |
		--        Res(1) LEVEL(6) Res(1) | SEQ(5) FRQ(3) | SNA(6) | UPCOST | DNCOST | CRC
		local qlty = extract_bits(buffer(0,1), 5, 3)
		local cnt = extract_bits(buffer(2,1), 0, 3)
		local slt = extract_bits(buffer(2,1), 3, 3)
		local cfp = extract_bits(buffer(2,2), 6, 10)
		local level = extract_bits(buffer(4,1), 1, 6)
		local seq = extract_bits(buffer(5,1), 0, 5)
		local frq = extract_bits(buffer(5,1), 5, 3)
		local sna = format_mac(buffer(6,6))
		t_bcn:add(F.BCN_QLTY, buffer(0,1), qlty)
		t_bcn:add(F.PKT_SID, buffer(1,1))
		t_bcn:add(F.BCN_CNT, buffer(2,1), cnt)
		t_bcn:add(F.BCN_SLT, buffer(2,1), slt)
		t_bcn:add(F.BCN_CFP, buffer(2,2), cfp)
		t_bcn:add(F.HDR_LEVEL, buffer(4,1), level)
		t_bcn:add(F.BCN_SEQ, buffer(5,1), seq)
		t_bcn:add(F.BCN_FRQ, buffer(5,1), frq)
		t_bcn:add(F.SNA, buffer(6,6), sna)
		t_bcn:add(F.BCN_UPCOST, buffer(12,1))
		t_bcn:add(F.BCN_DNCOST, buffer(13,1))
		pinfo.cols['info'] = "BCN SID=" .. buffer(1,1):uint() .. " LEVEL=" .. level .. " CNT=" .. cnt ..
			" SLT=" .. slt .. " CFP=" .. cfp .. " SEQ=" .. seq .. " FRQ=" .. frq
	else
		-- 1.4: Unused(2) HT(2) QLTY(4) | SID | LEVEL(6) CFP(10) | CSMA(1) POS(7) |
		--      FRA_LEN(2) PHYBC MACBC Res(4) | SEQ(5) FRQ(3) | SNA(6) | COST | CRC
		local qlty = extract_bits(buffer(0,1), 4, 4)
		local level = extract_bits(buffer(2,1), 0, 6)
		local cfp = extract_bits(buffer(2,2), 6, 10)
		local pos = extract_bits(buffer(4,1), 1, 7)
		local seq = extract_bits(buffer(6,1), 0, 5)
		local frq = extract_bits(buffer(6,1), 5, 3)
		t_bcn:add(F.BCN_QLTY, buffer(0,1), qlty)
		t_bcn:add(F.PKT_SID, buffer(1,1))
		t_bcn:add(F.HDR_LEVEL, buffer(2,1), level)
		t_bcn:add(F.BCN_CFP, buffer(2,2), cfp)
		t_bcn:add(F.BCN_CSMA, buffer(4,1), extract_bits(buffer(4,1), 0, 1))
		t_bcn:add(F.BCN_POS, buffer(4,1), pos)
		t_bcn:add(F.BCN_FRA_LEN, buffer(5,1), extract_bits(buffer(5,1), 0, 2))
		t_bcn:add(F.BCN_PHYBC, buffer(5,1), extract_bits(buffer(5,1), 2, 1))
		t_bcn:add(F.BCN_MACBC, buffer(5,1), extract_bits(buffer(5,1), 3, 1))
		t_bcn:add(F.BCN_SEQ, buffer(6,1), seq)
		t_bcn:add(F.BCN_FRQ, buffer(6,1), frq)
		t_bcn:add(F.SNA, buffer(7,6), format_mac(buffer(7,6)))
		t_bcn:add(F.BCN_COST, buffer(13,1))
		pinfo.cols['info'] = "BCN SID=" .. buffer(1,1):uint() .. " LEVEL=" .. level .. " POS=" .. pos ..
			" CFP=" .. cfp .. " SEQ=" .. seq .. " FRQ=" .. frq
	end
end

-- ---------------------------------------------------------------------------
-- control packets

local function dissect_reg(buffer, pinfo, t_prime, payload_offset, payload_len, ver, direction, lnid)
	if payload_len < 1 then
		pinfo.cols['info'] = "REG (truncated)"
		return
	end
	local n = extract_bits(buffer(payload_offset, 1), 0, 1)
	local tREG
	if direction == 0 and n == 0 then
		tREG = (lnid == 0x3FFF) and "REQ" or "ACK"
	elseif direction == 1 and n == 0 then
		tREG = "RSP"
	elseif direction == 1 and n == 1 then
		tREG = (lnid == 0x3FFF) and "REJ" or "UNR_B"
	else
		tREG = "UNR_S"
	end
	local t_reg = t_prime:add(F.REG_HDR, buffer(payload_offset, payload_len))
	t_reg:add(F.REG_N, buffer(payload_offset, 1), n)
	if payload_len < 8 then
		pinfo.cols['info'] = "REG_" .. tREG .. " LNID=" .. lnid
		return
	end
	local r   = extract_bits(buffer(payload_offset, 1), 1, 1)
	local spc = extract_bits(buffer(payload_offset, 1), 2, 2)
	local time = extract_bits(buffer(payload_offset+1, 1), 5, 3)
	local eui48 = format_mac(buffer(payload_offset+2, 6))
	t_reg:add(F.REG_R,   buffer(payload_offset, 1), r)
	t_reg:add(F.REG_SPC, buffer(payload_offset, 1), spc)
	if ver == 0 then
		-- 1.3.6: N R SPC(2) Res(2) CAP_SW CAP_PA | CAP_CFP CAP_DC CAP_MC CAP_PRM CAP_ARQ TIME(3)
		t_reg:add(F.REG_CAP_SW,  buffer(payload_offset, 1), extract_bits(buffer(payload_offset, 1), 6, 1))
		t_reg:add(F.REG_CAP_PA,  buffer(payload_offset, 1), extract_bits(buffer(payload_offset, 1), 7, 1))
		t_reg:add(F.REG_CAP_CFP, buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 0, 1))
		t_reg:add(F.REG_CAP_DC,  buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 1, 1))
		t_reg:add(F.REG_CAP_MC,  buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 2, 1))
		t_reg:add(F.REG_CAP_PRM, buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 3, 1))
		t_reg:add(F.REG_CAP_ARQ, buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 4, 1))
		t_reg:add(F.REG_TIME,    buffer(payload_offset+1, 1), time)
		t_reg:add(F.REG_EUI48,   buffer(payload_offset+2, 6), eui48)
		if spc >= 1 and payload_len >= 24 then
			t_reg:add(F.REG_SNK, buffer(payload_offset+8, 16))
			if payload_len >= 40 then
				t_reg:add(F.REG_AUK, buffer(payload_offset+24, 16))
			end
		end
	else
		-- 1.4: N R SPC(2) CAP_R CAP_BC CAP_SW CAP_PA | CAP_CFP CAP_DC ALV_F Res CAP_ARQ TIME(3)
		t_reg:add(F.REG_CAP_R,   buffer(payload_offset, 1), extract_bits(buffer(payload_offset, 1), 4, 1))
		t_reg:add(F.REG_CAP_BC,  buffer(payload_offset, 1), extract_bits(buffer(payload_offset, 1), 5, 1))
		t_reg:add(F.REG_CAP_SW,  buffer(payload_offset, 1), extract_bits(buffer(payload_offset, 1), 6, 1))
		t_reg:add(F.REG_CAP_PA,  buffer(payload_offset, 1), extract_bits(buffer(payload_offset, 1), 7, 1))
		t_reg:add(F.REG_CAP_CFP, buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 0, 1))
		t_reg:add(F.REG_CAP_DC,  buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 1, 1))
		t_reg:add(F.REG_ALV_F,   buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 2, 1))
		t_reg:add(F.REG_CAP_ARQ, buffer(payload_offset+1, 1), extract_bits(buffer(payload_offset+1, 1), 4, 1))
		t_reg:add(F.REG_TIME,    buffer(payload_offset+1, 1), time)
		t_reg:add(F.REG_EUI48,   buffer(payload_offset+2, 6), eui48)
		if payload_len >= 9 then
			-- RM_F(2) SAR_SIZE(3) Res(3), then CNT(4) SWK(24) WK(24) when SPC >= 1
			t_reg:add(F.REG_RM_F,     buffer(payload_offset+8, 1), extract_bits(buffer(payload_offset+8, 1), 0, 2))
			t_reg:add(F.REG_SAR_SIZE, buffer(payload_offset+8, 1), extract_bits(buffer(payload_offset+8, 1), 2, 3))
		end
		if spc >= 1 and payload_len >= 13 then
			t_reg:add(F.REG_CNT, buffer(payload_offset+9, 4))
			if payload_len >= 37 then
				t_reg:add(F.REG_SWK, buffer(payload_offset+13, 24))
				if payload_len >= 61 then
					t_reg:add(F.REG_WK, buffer(payload_offset+37, 24))
				end
			end
		end
	end
	pinfo.cols['info'] = "REG_" .. tREG .. " LNID=" .. lnid .. " EUI48=" .. eui48 .. " TIME=" .. time .. " SPC=" .. spc
end

local function dissect_con(buffer, pinfo, t_prime, payload_offset, payload_len, direction, lnid, ver, state_update)
	if payload_len < 2 then
		pinfo.cols['info'] = "CON (truncated)"
		return
	end
	-- N D ARQ E [AE] Res LCID(9)
	local n   = extract_bits(buffer(payload_offset, 1), 0, 1)
	local d   = extract_bits(buffer(payload_offset, 1), 1, 1)
	local arq = extract_bits(buffer(payload_offset, 1), 2, 1)
	local e   = extract_bits(buffer(payload_offset, 1), 3, 1)
	local con_lcid = extract_bits(buffer(payload_offset, 2), 7, 9)
	local tCON = ((n == 0) and "REQ" or "CLS") .. ((direction == 0) and "_S" or "_B")

	local t_con = t_prime:add(F.CON_HDR, buffer(payload_offset, payload_len))
	t_con:add(F.CON_N,   buffer(payload_offset, 1), n)
	t_con:add(F.CON_D,   buffer(payload_offset, 1), d)
	t_con:add(F.CON_ARQ, buffer(payload_offset, 1), arq)
	t_con:add(F.CON_E,   buffer(payload_offset, 1), e)
	t_con:add(F.CON_LCID, buffer(payload_offset, 2), con_lcid)

	local stop = payload_offset + payload_len
	local o = payload_offset + 2
	if e == 1 and stop >= o + 6 then
		t_con:add(F.CON_EUI48, buffer(o, 6), format_mac(buffer(o, 6)))
		o = o + 6
	end
	if d == 1 and stop >= o + 6 then
		t_con:add(F.CON_DCLCID, buffer(o, 2), extract_bits(buffer(o, 2), 7, 9))
		t_con:add(F.CON_DCNAD,  buffer(o+2, 1), extract_bits(buffer(o+2, 1), 0, 1))
		t_con:add(F.CON_DCLNID, buffer(o+2, 2), extract_bits(buffer(o+2, 2), 2, 14))
		t_con:add(F.CON_DSSID,  buffer(o+4, 1))
		t_con:add(F.CON_DCSID,  buffer(o+5, 1))
		o = o + 6
	end
	local con_type
	local txt
	if stop >= o + 2 then
		con_type = buffer(o, 1):uint()
		local dlen = buffer(o+1, 1):uint()
		t_con:add(F.CON_TYPE, buffer(o, 1))
		t_con:add(F.CON_DLEN, buffer(o+1, 1))
		o = o + 2
		if dlen > 0 and stop >= o + dlen then
			t_con:add(F.CON_DATA, buffer(o, dlen))
			txt = printable(buffer(o, dlen))
			if txt then t_con:add(F.CON_DATA_TXT, buffer(o, dlen), txt) end
		end
	end

	if state_update then
		local key = lnid .. ":" .. con_lcid
		if n == 0 then
			local c = conn_tbl[key] or {}
			c.arq = arq
			c.ctype = con_type or c.ctype
			c.from_con = true
			c.w, c.wo = 0, 0
			conn_tbl[key] = c
		else
			conn_tbl[key] = nil
		end
	end

	pinfo.cols['info'] = "CON_" .. tCON .. " LNID=" .. lnid .. " LCID=" .. con_lcid .. " ARQ=" .. arq ..
		(con_type and (" TYPE=" .. (ConTypes[con_type] or con_type)) or "") .. (txt and (" " .. txt) or "")
end

local function dissect_pro(buffer, pinfo, t_prime, payload_offset, payload_len, ver, direction, lnid)
	if payload_len < 2 then
		pinfo.cols['info'] = "PRO (truncated)"
		return
	end
	local t_pro = t_prime:add(F.PRO_HDR, buffer(payload_offset, payload_len))
	local n    = extract_bits(buffer(payload_offset, 1), 0, 1)
	local nsid = buffer(payload_offset+1, 1):uint()
	if ver == 0 then
		-- 1.3.6: N Res RQ(3) TIME(3) | NSID [| PNA(6) UPCOST DNCOST SWC]
		local rq   = extract_bits(buffer(payload_offset, 1), 2, 3)
		local time = extract_bits(buffer(payload_offset, 1), 5, 3)
		t_pro:add(F.PRO_N,    buffer(payload_offset,   1), n)
		t_pro:add(F.PRO_RQ,   buffer(payload_offset,   1), rq)
		t_pro:add(F.PRO_TIME, buffer(payload_offset,   1), time)
		t_pro:add(F.PRO_NSID, buffer(payload_offset+1, 1))
		local tPRO
		if direction == 0 and n == 0 then
			tPRO = (nsid == 0xFF) and "REQ_S" or "ACK"
		elseif direction == 1 and n == 0 then
			tPRO = "REQ_B"
		elseif direction == 1 and n == 1 then
			tPRO = (nsid == 0xFF) and "REJ" or "DEM_B"
		else
			tPRO = "DEM_S"
		end
		local info = ""
		if tPRO == "REQ_S" and payload_len >= 10 then
			local pna = format_mac(buffer(payload_offset+2, 6))
			t_pro:add(F.PRO_PNA,    buffer(payload_offset+2, 6), pna)
			t_pro:add(F.PRO_UPCOST, buffer(payload_offset+8, 1))
			t_pro:add(F.PRO_DNCOST, buffer(payload_offset+9, 1))
			info = " PNA=" .. pna .. " UPCOST=" .. buffer(payload_offset+8, 1):uint() ..
				" DNCOST=" .. buffer(payload_offset+9, 1):uint()
			if payload_len >= 11 then
				t_pro:add(F.PRO_SWC_DC,  buffer(payload_offset+10, 1), extract_bits(buffer(payload_offset+10, 1), 3, 1))
				t_pro:add(F.PRO_SWC_MC,  buffer(payload_offset+10, 1), extract_bits(buffer(payload_offset+10, 1), 4, 1))
				t_pro:add(F.PRO_SWC_PRM, buffer(payload_offset+10, 1), extract_bits(buffer(payload_offset+10, 1), 5, 1))
				t_pro:add(F.PRO_SWC_ARQ, buffer(payload_offset+10, 1), extract_bits(buffer(payload_offset+10, 1), 6, 1))
			end
		end
		pinfo.cols['info'] = "PRO_" .. tPRO .. " LNID=" .. lnid .. " RQ=" .. rq .. " NSID=" .. nsid .. info
		return
	end
	-- 1.4: N BCN_POS(7) | NSID | RQ(3) TIME(3) SEQ(5) FRQ(3) MOD(2) | ACK DS Res(6) [| caps PNA(6) COST]
	t_pro:add(F.PRO_N,       buffer(payload_offset,   1), n)
	t_pro:add(F.PRO_BCN_POS, buffer(payload_offset,   1), extract_bits(buffer(payload_offset, 1), 1, 7))
	t_pro:add(F.PRO_NSID,    buffer(payload_offset+1, 1))
	if payload_len < 5 then
		pinfo.cols['info'] = "PRO LNID=" .. lnid .. " NSID=" .. nsid .. " (short)"
		return
	end
	local rq  = extract_bits(buffer(payload_offset+2, 1), 0, 3)
	local mod = extract_bits(buffer(payload_offset+3, 1), 6, 2)
	local ack = extract_bits(buffer(payload_offset+4, 1), 0, 1)
	t_pro:add(F.PRO_RQ,    buffer(payload_offset+2, 1), rq)
	t_pro:add(F.PRO_TIME,  buffer(payload_offset+2, 1), extract_bits(buffer(payload_offset+2, 1), 3, 3))
	t_pro:add(F.PRO_SEQ,   buffer(payload_offset+2, 2), extract_bits(buffer(payload_offset+2, 2), 6, 5))
	t_pro:add(F.PRO_FRQ,   buffer(payload_offset+3, 1), extract_bits(buffer(payload_offset+3, 1), 3, 3))
	t_pro:add(F.PRO_MOD,   buffer(payload_offset+3, 1), mod)
	t_pro:add(F.PRO_ACK_F, buffer(payload_offset+4, 1), ack)
	t_pro:add(F.PRO_DS,    buffer(payload_offset+4, 1), extract_bits(buffer(payload_offset+4, 1), 1, 1))
	local tPRO
	if n == 0 and ack == 1 then
		tPRO = "ACK"
	elseif n == 1 and ack == 1 then
		tPRO = "NACK"
	elseif n == 0 then
		tPRO = (direction == 0) and "REQ_S" or "REQ_B"
	else
		tPRO = (direction == 0) and "DEM_S" or "DEM_B"
	end
	local info = ""
	if tPRO == "REQ_S" and payload_len >= 13 then
		local pna = format_mac(buffer(payload_offset+6, 6))
		t_pro:add(F.PRO_PN_BC,   buffer(payload_offset+5, 1), extract_bits(buffer(payload_offset+5, 1), 0, 1))
		t_pro:add(F.PRO_PN_R,    buffer(payload_offset+5, 1), extract_bits(buffer(payload_offset+5, 1), 1, 1))
		t_pro:add(F.PRO_SWC_DC,  buffer(payload_offset+5, 1), extract_bits(buffer(payload_offset+5, 1), 2, 1))
		t_pro:add(F.PRO_SWC_ARQ, buffer(payload_offset+5, 1), extract_bits(buffer(payload_offset+5, 1), 3, 1))
		t_pro:add(F.PRO_PNA,     buffer(payload_offset+6, 6), pna)
		t_pro:add(F.PRO_COST,    buffer(payload_offset+12, 1))
		info = " PNA=" .. pna .. " COST=" .. buffer(payload_offset+12, 1):uint()
	end
	pinfo.cols['info'] = "PRO_" .. tPRO .. " LNID=" .. lnid .. " RQ=" .. rq .. " NSID=" .. nsid ..
		" MOD=" .. mod .. info
end

local function dissect_bsi(buffer, pinfo, t_prime, payload_offset, payload_len, direction, lnid)
	if payload_len < 2 then
		pinfo.cols['info'] = "BSI (truncated)"
		return
	end
	local frq = extract_bits(buffer(payload_offset,   1), 5, 3)
	local slt = extract_bits(buffer(payload_offset+1, 1), 0, 3)
	local seq = extract_bits(buffer(payload_offset+1, 1), 3, 5)
	local t_bsi = t_prime:add(F.BSI_HDR, buffer(payload_offset, 2))
	t_bsi:add(F.BSI_FRQ, buffer(payload_offset,   1), frq)
	t_bsi:add(F.BSI_SLT, buffer(payload_offset+1, 1), slt)
	t_bsi:add(F.BSI_SEQ, buffer(payload_offset+1, 1), seq)
	pinfo.cols['info'] = "BSI_" .. ((direction == 0) and "ACK" or "IND") .. " LNID=" .. lnid ..
		" FRQ=" .. frq .. " SLT=" .. slt .. " SEQ=" .. seq
end

local function dissect_fra(buffer, pinfo, t_prime, payload_offset, payload_len, ver, lnid)
	if payload_len < 3 then
		pinfo.cols['info'] = "FRA (truncated)"
		return
	end
	local t_fra = t_prime:add(F.FRA_HDR, buffer(payload_offset, 3))
	if ver == 0 then
		-- 1.3.6: TYP(2) Res(4) CFP(10) SEQ(5) BCN(3)
		local fra_typ = extract_bits(buffer(payload_offset, 2), 0, 2)
		local fra_cfp = extract_bits(buffer(payload_offset, 2), 6, 10)
		local fra_seq = extract_bits(buffer(payload_offset+2, 1), 0, 5)
		local fra_bcn = extract_bits(buffer(payload_offset+2, 1), 5, 3)
		t_fra:add(F.FRA_TYP, buffer(payload_offset, 1), fra_typ)
		t_fra:add(F.FRA_CFP, buffer(payload_offset, 2), fra_cfp)
		t_fra:add(F.FRA_SEQ, buffer(payload_offset+2, 1), fra_seq)
		t_fra:add(F.FRA_BCN, buffer(payload_offset+2, 1), fra_bcn)
		pinfo.cols['info'] = "FRA " .. (FRAType[fra_typ] or "UNK") .. " LNID=" .. lnid .. " CFP=" .. fra_cfp ..
			" SEQ=" .. fra_seq .. " BCN=" .. fra_bcn
	else
		-- 1.4: Res(2) LEN(2) PHYBC Res CFP(10) SEQ(5) Res(3)
		local fra_len = extract_bits(buffer(payload_offset, 1), 2, 2)
		local fra_phybc = extract_bits(buffer(payload_offset, 1), 4, 1)
		local fra_cfp = extract_bits(buffer(payload_offset, 2), 6, 10)
		local fra_seq = extract_bits(buffer(payload_offset+2, 1), 0, 5)
		t_fra:add(F.FRA_LEN, buffer(payload_offset, 1), fra_len)
		t_fra:add(F.FRA_PHYBC, buffer(payload_offset, 1), fra_phybc)
		t_fra:add(F.FRA_CFP, buffer(payload_offset, 2), fra_cfp)
		t_fra:add(F.FRA_SEQ, buffer(payload_offset+2, 1), fra_seq)
		pinfo.cols['info'] = "FRA LNID=" .. lnid .. " LEN=" .. fra_len .. " PHYBC=" .. fra_phybc ..
			" CFP=" .. fra_cfp .. " SEQ=" .. fra_seq
	end
end

local function dissect_alv(buffer, pinfo, t_prime, payload_offset, payload_len, ver, direction, lnid)
	if ver == 0 then
		-- 1.3.6: RXCNT(3) TXCNT(3) Res(2) | Res(5) TIME(3) | SSID
		if payload_len < 3 then
			pinfo.cols['info'] = "ALV (truncated)"
			return
		end
		local f = buffer(payload_offset, 3)
		local rxcnt = extract_bits(f, 0, 3)
		local txcnt = extract_bits(f, 3, 3)
		local time  = extract_bits(f, 13, 3)
		local ssid  = extract_bits(f, 16, 8)
		local t_alv = t_prime:add(F.ALV, f)
		t_alv:add(F.ALV_RXCNT, buffer(payload_offset, 1), rxcnt)
		t_alv:add(F.ALV_TXCNT, buffer(payload_offset, 1), txcnt)
		t_alv:add(F.ALV_TIME,  buffer(payload_offset+1, 1), time)
		t_alv:add(F.ALV_SSID,  buffer(payload_offset+2, 1), ssid)
		pinfo.cols['info'] = ((direction == 0) and "ALV_S" or "ALV_B") .. " LNID=" .. lnid ..
			" RXCNT=" .. rxcnt .. " TXCNT=" .. txcnt .. " TIME=" .. time .. " SSID=" .. ssid
		return
	end
	if payload_len < 1 then
		pinfo.cols['info'] = "ALV (truncated)"
		return
	end
	local alv_r = extract_bits(buffer(payload_offset, 1), 0, 1)
	if alv_r == 0 then
		-- ALV_ACK_B / ALV_ACK_S: R Res(3) RX_ENC(4) | RX_SNR(4) RX_POW(4)
		if payload_len < 2 then
			pinfo.cols['info'] = "ALV ACK (truncated)"
			return
		end
		local f = buffer(payload_offset, 2)
		local rx_enc = extract_bits(f, 4, 4)
		local rx_snr = extract_bits(f, 8, 4)
		local rx_pow = extract_bits(f, 12, 4)
		local t_alv = t_prime:add(F.ALV, f)
		t_alv:add(F.ALV_R,      buffer(payload_offset, 1), alv_r)
		t_alv:add(F.ALV_RX_ENC, buffer(payload_offset, 1), rx_enc)
		t_alv:add(F.ALV_RX_SNR, buffer(payload_offset+1, 1), rx_snr)
		t_alv:add(F.ALV_RX_POW, buffer(payload_offset+1, 1), rx_pow)
		pinfo.cols['info'] = ((direction == 0) and "ALV_ACK_S" or "ALV_ACK_B") .. " LNID=" .. lnid ..
			" RX_ENC=" .. (EncNames[rx_enc] or rx_enc) .. " RX_SNR=" .. rx_snr .. " RX_POW=" .. rx_pow
		return
	end
	-- ALV_REQ_B / ALV_RSP_S: R RTL(4) TIME(3) | MIN_LEVEL(6) Res(2) | TX_SEQ(3) Res(5) | hops
	if payload_len < 3 then
		pinfo.cols['info'] = "ALV REQ/RSP (truncated)"
		return
	end
	local rtl       = extract_bits(buffer(payload_offset, 1), 1, 4)
	local time      = extract_bits(buffer(payload_offset, 1), 5, 3)
	local min_level = extract_bits(buffer(payload_offset+1, 1), 0, 6)
	local tx_seq    = extract_bits(buffer(payload_offset+2, 1), 0, 3)
	local t_alv = t_prime:add(F.ALV, buffer(payload_offset, payload_len))
	t_alv:add(F.ALV_R,         buffer(payload_offset, 1), alv_r)
	t_alv:add(F.ALV_RTL,       buffer(payload_offset, 1), rtl)
	t_alv:add(F.ALV_TIME,      buffer(payload_offset, 1), time)
	t_alv:add(F.ALV_MIN_LEVEL, buffer(payload_offset+1, 1), min_level)
	t_alv:add(F.ALV_TX_SEQ,    buffer(payload_offset+2, 1), tx_seq)
	local hop = 0
	local rec_offset = payload_offset + 3
	while rec_offset < payload_offset + payload_len do
		local rb = buffer(rec_offset, 1)
		local v_ld, rep_d = extract_bits(rb, 0, 1), extract_bits(rb, 1, 3)
		local v_lu, rep_u = extract_bits(rb, 4, 1), extract_bits(rb, 5, 3)
		local t_hop = t_alv:add(rb, "Hop " .. hop .. ": V_LD=" .. v_ld .. " REP_D=" .. rep_d ..
			" V_LU=" .. v_lu .. " REP_U=" .. rep_u)
		t_hop:add(F.ALV_V_LD,  rb, v_ld)
		t_hop:add(F.ALV_REP_D, rb, rep_d)
		t_hop:add(F.ALV_V_LU,  rb, v_lu)
		t_hop:add(F.ALV_REP_U, rb, rep_u)
		hop = hop + 1
		rec_offset = rec_offset + 1
	end
	pinfo.cols['info'] = ((direction == 0) and "ALV_RSP_S" or "ALV_REQ_B") .. " LNID=" .. lnid ..
		" RTL=" .. rtl .. " TIME=" .. time .. " TX_SEQ=" .. tx_seq .. " HOPS=" .. hop
end

local function dissect_prm(buffer, pinfo, t_prime, payload_offset, payload_len, lnid)
	if payload_len < 1 then
		pinfo.cols['info'] = "PRM (truncated)"
		return
	end
	local prm_r   = extract_bits(buffer(payload_offset, 1), 0, 1)
	local prm_n   = extract_bits(buffer(payload_offset, 1), 1, 1)
	local prm_snr = extract_bits(buffer(payload_offset, 1), 5, 3)
	local t_prm = t_prime:add(F.PRM_HDR, buffer(payload_offset, 1))
	t_prm:add(F.PRM_R,   buffer(payload_offset, 1), prm_r)
	t_prm:add(F.PRM_N,   buffer(payload_offset, 1), prm_n)
	t_prm:add(F.PRM_SNR, buffer(payload_offset, 1), prm_snr)
	local tPRM = (prm_r == 0) and "REQ" or ((prm_n == 1) and "REJ" or "ACK")
	pinfo.cols['info'] = "PRM_" .. tPRM .. " LNID=" .. lnid .. " SNR=" .. prm_snr
end

-- ---------------------------------------------------------------------------
-- data packets: subheaders, SAR and upper layers

local function dissect_arq_subheader(buffer, t_prime, start_offset, stop, source)
	local sh_len = arq_len(buffer, start_offset, stop)
	local t_arq = t_prime:add(F.ARQ_HDR, buffer(start_offset, sh_len))
	t_arq:add(F.ARQ_SOURCE, source)
	local b0 = buffer(start_offset, 1)
	local m = extract_bits(b0, 0, 1)
	local pktid = extract_bits(b0, 2, 6)
	t_arq:add(F.ARQ_M,     b0, m)
	t_arq:add(F.ARQ_FLUSH, b0, extract_bits(b0, 1, 1))
	t_arq:add(F.ARQ_PKTID, b0, pktid)
	local s = "PKTID=" .. pktid
	for o = start_offset + 1, start_offset + sh_len - 1 do
		local ib = buffer(o, 1)
		local im = extract_bits(ib, 0, 1)
		if extract_bits(ib, 1, 1) == 1 then
			local v = extract_bits(ib, 2, 6)
			t_arq:add(F.ARQ_NACKID, ib, v)
			s = s .. " NACK=" .. v
		elseif im == 1 then
			t_arq:add(F.ARQ_WINSIZE, ib, extract_bits(ib, 3, 5))
		else
			local v = extract_bits(ib, 2, 6)
			t_arq:add(F.ARQ_ACKID, ib, v)
			s = s .. " ACK=" .. v
		end
	end
	return sh_len, s
end

local function u32(buffer, o)
	return buffer(o, 4):uint()
end

local function dissect_fu(buffer, tree, o, stop, ver)
	local t = bit.rshift(buffer(o, 1):uint(), 4)
	local name = FuTypes[t] or ("FU_" .. t)
	local n = stop - o
	tree:add(F.FU_TYPE, buffer(o, 1), t)
	tree:add(F.FU_VERSION, buffer(o, 1), extract_bits(buffer(o, 1), 4, 2))
	local info = name
	if t == 0 and n >= 9 then
		local ps = ({ [0] = 32, [1] = 64, [2] = 128, [3] = 192 })[bit.band(buffer(o, 1):uint(), 3)]
		tree:add(F.FU_PAGE_SIZE, buffer(o, 1), ps)
		tree:add(F.FU_IMG_SIZE, buffer(o+1, 4))
		tree:add(F.FU_CRC, buffer(o+5, 4))
		info = info .. string.format(" size=%d crc=%08X page=%d", u32(buffer, o+1), u32(buffer, o+5), ps)
		if n >= 11 then
			tree:add(F.FU_SIGN_ALG, buffer(o+9, 1), bit.rshift(buffer(o+9, 1):uint(), 4))
			tree:add(F.FU_SIGN_LEN, buffer(o+10, 1))
			info = info .. " sign=" .. bit.rshift(buffer(o+9, 1):uint(), 4) .. "/" .. buffer(o+10, 1):uint()
		end
	elseif t == 1 and n >= 5 then
		tree:add(F.FU_RESTART, buffer(o+1, 2))
		tree:add(F.FU_SAFETY, buffer(o+3, 2))
		info = info .. " restart=" .. buffer(o+1, 2):uint() .. " safety=" .. buffer(o+3, 2):uint()
	elseif t == 5 and n >= 2 then
		local st = bit.rshift(buffer(o+1, 1):uint(), 4)
		tree:add(F.FU_STATE, buffer(o+1, 1), st)
		info = info .. " " .. (FuStates[st] or st)
		if n >= 6 then
			tree:add(F.FU_CRC, buffer(o+2, 4))
			info = info .. string.format(" crc=%08X", u32(buffer, o+2))
		end
		if st == 1 and n >= 10 then
			tree:add(F.FU_RECEIVED, buffer(o+6, 4))
			info = info .. " received=" .. u32(buffer, o+6)
		elseif st == 5 and n >= 8 then
			local code = buffer(o+6, 2):uint()
			tree:add(F.FU_EXC_PERM, buffer(o+6, 1), bit.rshift(code, 15))
			tree:add(F.FU_EXC_CODE, buffer(o+6, 1), bit.band(bit.rshift(code, 8), 0x7F))
			tree:add(F.FU_EXC_VEND, buffer(o+7, 1))
			info = info .. " exception=" .. (FuExceptions[bit.band(bit.rshift(code, 8), 0x7F)] or "?") ..
				(bit.rshift(code, 15) == 1 and " (permanent)" or "")
		end
	elseif (t == 6 or t == 7) and n >= 5 then
		tree:add(F.FU_PAGE, buffer(o+1, 4))
		info = info .. " page=" .. u32(buffer, o+1)
	elseif (t == 8 or t == 9) and n >= 5 then
		local p = o + 1
		if ver == 1 then
			tree:add(F.FU_RECEIVED, buffer(p, 4))
			info = info .. " received=" .. u32(buffer, p)
			p = p + 4
		end
		if t == 8 and stop >= p + 4 then
			tree:add(F.FU_PAGE, buffer(p, 4))
			info = info .. " page=" .. u32(buffer, p)
		end
	elseif t == 10 then
		for p = o + 1, stop - 1 do
			tree:add(F.FU_INFO, buffer(p, 1), FuInfoIds[buffer(p, 1):uint()] or ("id " .. buffer(p, 1):uint()))
		end
	elseif t == 11 then
		local p = o + 1
		while p + 2 <= stop do
			local iid = buffer(p, 1):uint()
			local ln = bit.band(buffer(p+1, 1):uint(), 0x1F)
			if p + 2 + ln > stop then break end
			local val = (ln > 0) and (printable(buffer(p+2, ln)) or tostring(buffer(p+2, ln):bytes())) or ""
			local label = FuInfoIds[iid] or ("id " .. iid)
			tree:add(F.FU_INFO, buffer(p, 2 + ln), label .. ": " .. val)
			info = info .. " " .. label .. "=" .. val
			p = p + 2 + ln
		end
	end
	return info
end

local function dissect_mgmt(buffer, t_prime, o, stop, ver)
	local b0, b1 = buffer(o, 1):uint(), buffer(o+1, 1):uint()
	local mlen = b0 * 4 + bit.rshift(b1, 6)
	local mtype = bit.band(b1, 0x3F)
	local t = t_prime:add(F.MGMT, buffer(o, stop - o))
	t:add(F.MGMT_LEN, buffer(o, 2), mlen)
	t:add(F.MGMT_TYPE, buffer(o+1, 1), mtype)
	local p = o + 2
	local name = MgmtTypes[mtype] or string.format("MGMT_VENDOR_%02X", mtype)
	if mtype == 5 and p < stop then
		return dissect_fu(buffer, t, p, stop, ver)
	elseif mtype == 0 then
		while p + 3 <= stop do
			t:add(F.PIB_ATTR, buffer(p, 2))
			t:add(F.PIB_INDEX, buffer(p+2, 1))
			name = name .. string.format(" %04X/%d", buffer(p, 2):uint(), buffer(p+2, 1):uint())
			p = p + 3
		end
	elseif mtype == 1 and stop - p >= 4 then
		t:add(F.PIB_ATTR, buffer(p, 2))
		t:add(F.PIB_INDEX, buffer(p+2, 1))
		if stop - p > 4 then t:add(F.PIB_VALUE, buffer(p+3, stop - p - 4)) end
		t:add(F.PIB_NEXT, buffer(stop - 1, 1))
		name = name .. string.format(" %04X", buffer(p, 2):uint())
	elseif mtype == 2 and stop - p >= 2 then
		t:add(F.PIB_ATTR, buffer(p, 2))
		if stop - p > 2 then t:add(F.PIB_VALUE, buffer(p+2, stop - p - 2)) end
		name = name .. string.format(" %04X", buffer(p, 2):uint())
	end
	return name
end

local dlms_dissector = nil
local dlms_checked = false

local function dissect_432(buffer, pinfo, tree, t_prime, o, stop, single)
	local t = t_prime:add(F.CL432, buffer(o, 3))
	t:add(F.CL432_CTL, buffer(o, 1))
	t:add(F.CL432_DSAP, buffer(o+1, 1))
	t:add(F.CL432_SSAP, buffer(o+2, 1))
	if stop - o <= 3 then
		return "4-32 " .. (Cl432Controls[buffer(o, 1):uint()] or "REPLY")
	end
	local tag = buffer(o+3, 1):uint()
	t_prime:add(F.DLMS_TAG, buffer(o+3, 1))
	local name = DlmsTags[tag] or string.format("DLMS tag %02X", tag)
	if single then
		if not dlms_checked then
			dlms_checked = true
			local ok, d = pcall(Dissector.get, "dlms")
			if ok then dlms_dissector = d end
		end
		if dlms_dissector then
			local ok = pcall(function() dlms_dissector:call(buffer(o+3, stop - o - 3):tvb(), pinfo, tree) end)
			if ok then return name end
		end
	end
	t_prime:add(F.DLMS_DATA, buffer(o+3, stop - o - 3))
	return name
end

local function dissect_general_pdu(buffer, pinfo, tree, t_prime, crc_ok)
	local frame_len = buffer:len()
	local ver = extract_bits(buffer(0,1), 0, 2)
	local hlen = (ver == 0) and 9 or 10
	if frame_len < hlen + 4 then
		pinfo.cols['info'] = "General PDU (truncated)"
		return
	end
	local direction = extract_bits(buffer(0,2), 9, 1)
	local level = extract_bits(buffer(0,2), 10, 6)
	local t_hdr = t_prime:add(F.HDR, buffer(0,3))
	t_hdr:add(F.HT, buffer(0,1), extract_bits(buffer(0,1), 2, 2))
	t_hdr:add(F.HDR_RESERVED, buffer(0,2), extract_bits(buffer(0,2), 4, 5))
	t_hdr:add(F.HDR_DO, buffer(1,1), direction)
	t_hdr:add(F.HDR_LEVEL, buffer(1,1), level)
	t_hdr:add(F.HDR_HCS, buffer(2,1))

	local ph = buffer(3, hlen - 3)
	local t_pkt = t_prime:add(F.PKT, ph)
	local c = extract_bits(ph, 6, 1)
	local lc = extract_bits(ph, 7, 9)
	local sid = extract_bits(ph, 16, 8)
	local lnid = extract_bits(ph, 24, 14)
	local pkt_len = extract_bits(ph, 39, 9)
	local tref, pkt_arq, psh = 0, 0, 0
	if ver == 0 then
		-- 1.3.6: Res(3) NAD PRIO(2) C LCID/CTYPE(9) | SID | LNID(14) SPAD LEN(9)
		t_pkt:add(F.PKT_NAD, buffer(3,1), extract_bits(ph, 3, 1))
		t_pkt:add(F.PKT_PRIO, buffer(3,1), extract_bits(ph, 4, 2))
		t_pkt:add(F.PKT_C, buffer(3,1), c)
		t_pkt:add(c == 1 and F.PKT_CTYPE or F.PKT_LCID, buffer(3,2), lc)
		t_pkt:add(F.PKT_SID, buffer(5,1), sid)
		t_pkt:add(F.PKT_LNID, buffer(6,2), lnid)
		t_pkt:add(F.PKT_SPAD, buffer(7,1), extract_bits(ph, 38, 1))
		t_pkt:add(F.PKT_LEN, buffer(7,2), pkt_len)
	else
		-- 1.4: RM(4) PRIO(2) C LCID/CTYPE(9) | SID | LNID(14) Res LEN(9) | NAD TREF ARQ PSH Res(4)
		tref = extract_bits(ph, 49, 1)
		pkt_arq = extract_bits(ph, 50, 1)
		psh = extract_bits(ph, 51, 1)
		t_pkt:add(F.PKT_RM, buffer(3,1), extract_bits(ph, 0, 4))
		t_pkt:add(F.PKT_PRIO, buffer(3,1), extract_bits(ph, 4, 2))
		t_pkt:add(F.PKT_C, buffer(3,1), c)
		t_pkt:add(c == 1 and F.PKT_CTYPE or F.PKT_LCID, buffer(3,2), lc)
		t_pkt:add(F.PKT_SID, buffer(5,1), sid)
		t_pkt:add(F.PKT_LNID, buffer(6,2), lnid)
		t_pkt:add(F.PKT_LEN, buffer(7,2), pkt_len)
		t_pkt:add(F.PKT_NAD, buffer(9,1), extract_bits(ph, 48, 1))
		t_pkt:add(F.PKT_TREF, buffer(9,1), tref)
		t_pkt:add(F.PKT_ARQ, buffer(9,1), pkt_arq)
		t_pkt:add(F.PKT_PSH, buffer(9,1), psh)
	end

	local off = hlen
	local stop = math.min(hlen + pkt_len, frame_len - 4)
	local encrypted = false
	if psh == 1 and off < stop then
		local sb = buffer(off, 1)
		local lnid_p = extract_bits(sb, 4, 1)
		local size = (lnid_p == 1) and 7 or 5
		if off + size <= stop then
			local t_psh = t_prime:add(F.PSH_HDR, buffer(off, size))
			t_psh:add(F.PSH_ENC, sb, extract_bits(sb, 0, 1))
			t_psh:add(F.PSH_KEY, sb, extract_bits(sb, 1, 3))
			t_psh:add(F.PSH_LNID_P, sb, lnid_p)
			t_psh:add(F.PSH_CNT, buffer(off+1, 4))
			if lnid_p == 1 then t_psh:add(F.PSH_LNID, buffer(off+5, 2), extract_bits(buffer(off+5, 2), 2, 14)) end
			encrypted = extract_bits(sb, 0, 1) == 1
		end
		off = off + size
	end
	if tref == 1 and off + 5 <= stop then
		local t_tref = t_prime:add(F.TREF_HDR, buffer(off, 5))
		t_tref:add(F.TREF_SEQ, buffer(off, 1), extract_bits(buffer(off, 1), 0, 5))
		t_tref:add(F.TREF_TIME, buffer(off+1, 4))
		off = off + 5
	end
	local payload_len = math.max(stop - off, 0)

	if c == 1 then
		if encrypted then
			if payload_len > 0 then t_prime:add(F.ControlData, buffer(off, payload_len)) end
			pinfo.cols['info'] = (CTypes[lc] or ("CTYPE=" .. lc)) .. " LNID=" .. lnid .. " (encrypted)"
		elseif lc == 1 then
			dissect_reg(buffer, pinfo, t_prime, off, payload_len, ver, direction, lnid)
		elseif lc == 2 then
			dissect_con(buffer, pinfo, t_prime, off, payload_len, direction, lnid, ver,
				(not pinfo.visited) and crc_ok ~= false)
		elseif lc == 3 then
			dissect_pro(buffer, pinfo, t_prime, off, payload_len, ver, direction, lnid)
		elseif lc == 4 then
			dissect_bsi(buffer, pinfo, t_prime, off, payload_len, direction, lnid)
		elseif lc == 5 then
			dissect_fra(buffer, pinfo, t_prime, off, payload_len, ver, lnid)
		elseif lc == 7 then
			dissect_alv(buffer, pinfo, t_prime, off, payload_len, ver, direction, lnid)
		elseif lc == 9 then
			dissect_prm(buffer, pinfo, t_prime, off, payload_len, lnid)
		else
			if payload_len > 0 then t_prime:add(F.ControlData, buffer(off, payload_len)) end
			pinfo.cols['info'] = (CTypes[lc] or ("CTYPE=" .. lc)) .. " LNID=" .. lnid
		end
		return
	end

	-- data packet
	local info = ((direction == 0) and "DATA_S" or "DATA_B") .. " LNID=" .. lnid .. " LCID=" .. lc
	if encrypted then
		if payload_len > 0 then t_prime:add(F.CPCS_DATA, buffer(off, payload_len)) end
		pinfo.cols['info'] = info .. " (encrypted)"
		return
	end

	-- connection knowledge: ARQ (1.3.6) and connection type, decided on the first pass
	local fs = frame_tbl[pinfo.number]
	if fs == nil then
		fs = {}
		local key = lnid .. ":" .. lc
		local cs = conn_tbl[key]
		if ver == 0 then
			local mode = prime_proto.prefs.arq136
			if cs and cs.from_con then
				fs.arq, fs.arq_src = (cs.arq == 1), "CON"
			elseif mode == 1 then
				fs.arq, fs.arq_src = true, "preference (always)"
			elseif mode == 2 then
				fs.arq, fs.arq_src = false, nil
			else
				local w, wo = arq136_votes(buffer, off, stop)
				if crc_ok ~= false then
					cs = cs or { w = 0, wo = 0 }
					cs.w, cs.wo = cs.w + w, cs.wo + wo
					conn_tbl[key] = cs
				end
				if w ~= wo then
					fs.arq = w > wo
				else
					fs.arq = cs ~= nil and cs.w > cs.wo
				end
				fs.arq_src = "guess"
			end
		else
			fs.arq = (pkt_arq == 1)
			fs.arq_src = "packet header"
		end
		if cs and cs.from_con and cs.ctype then
			fs.ctype = cs.ctype
		end
		frame_tbl[pinfo.number] = fs
	end

	if fs.arq and off < stop then
		local l, s = dissect_arq_subheader(buffer, t_prime, off, stop, fs.arq_src or "?")
		if fs.arq_src == "guess" then t_prime:add_proto_expert_info(ef_arq_guess) end
		info = info .. " " .. s
		off = off + l
	end
	if off >= stop then
		pinfo.cols['info'] = info .. ((fs.arq) and " (ARQ only)" or "")
		return
	end

	local sb = buffer(off, 1)
	local sar_type = extract_bits(sb, 0, 2)
	local sar_val = extract_bits(sb, 2, 6)
	local t_sar = t_prime:add(F.SAR_HDR, sb)
	t_sar:add(F.SAR_TYPE, sb, sar_type)
	t_sar:add(sar_type == 0 and F.SAR_NSEGS or F.SAR_SEQ, sb, sar_val)
	info = info .. " SAR=" .. ({ [0] = "F", [1] = "M", [2] = "L", [3] = "L" })[sar_type] .. "/" .. sar_val
	off = off + 1
	local dstop = stop
	if sar_type == 3 and dstop - off >= 4 then
		t_prime:add(F.SAR_CRC, buffer(dstop - 4, 4))
		dstop = dstop - 4
	end
	if off >= dstop then
		pinfo.cols['info'] = info
		return
	end

	if crc_ok == false then
		-- payload of a corrupted frame: do not guess upper layers from it
		t_prime:add(F.CPCS_DATA, buffer(off, dstop - off))
		pinfo.cols['info'] = info
		return
	end
	local proto
	if fs.ctype == 4 then
		proto = "mgmt"
	elseif fs.ctype == 3 then
		proto = "432"
	elseif sar_type == 0 then
		if looks_like_mgmt(buffer, off, dstop, sar_val == 0) and not looks_like_432(buffer, off, dstop) then
			proto = "mgmt"
		elseif looks_like_432(buffer, off, dstop) then
			proto = "432"
		end
	end
	if sar_type == 0 and proto == "mgmt" and dstop - off >= 2 then
		info = info .. " " .. dissect_mgmt(buffer, t_prime, off, dstop, ver)
	elseif sar_type == 0 and proto == "432" and dstop - off >= 3 then
		info = info .. " " .. dissect_432(buffer, pinfo, tree, t_prime, off, dstop, sar_val == 0)
	else
		t_prime:add(F.CPCS_DATA, buffer(off, dstop - off))
	end
	pinfo.cols['info'] = info
end

function prime_proto.dissector(buffer, pinfo, tree)
	local frame_len = buffer:len()
	if frame_len < 1 then
		return
	end
	local t_prime = tree:add(prime_proto, buffer())
	local ver = extract_bits(buffer(0,1), 0, 2)
	local prime_ht = extract_bits(buffer(0,1), 2, 2)
	pinfo.cols['protocol'] = (ver == 1) and "PRIME 1.4" or ((ver == 0) and "PRIME 1.3.6" or "PRIME")
	pinfo.cols['info'] = PrimeHT[prime_ht] or ("HT=" .. prime_ht)
	t_prime:add(F.VERSION, buffer(0,1), (ver == 1) and "1.4" or ((ver == 0) and "1.3.6" or ("marker " .. ver)))

	local crc_ok, sna_used = nil, nil
	if ver <= 1 and prime_ht <= 2 then
		crc_ok, sna_used = check_crc(buffer, prime_ht)
	end
	if prime_ht == 2 and crc_ok and frame_len >= 18 then
		add_sna(buffer((ver == 0) and 6 or 7, 6):bytes(), "beacon")
	end

	if ver > 1 then
		pinfo.cols['info'] = "Bad version marker " .. ver
	elseif prime_ht == 0 then
		dissect_general_pdu(buffer, pinfo, tree, t_prime, crc_ok)
	elseif prime_ht == 1 then
		dissect_pnpdu(buffer, pinfo, t_prime)
	elseif prime_ht == 2 then
		dissect_bcn(buffer, pinfo, t_prime)
	elseif frame_len > 5 then
		t_prime:add(F.ControlData, buffer(1, frame_len - 5))
	end

	if prime_ht ~= 1 and frame_len >= 5 then
		t_prime:add(F.CRC, buffer(frame_len - 4, 4))
	end
	if crc_ok ~= nil then
		local it = t_prime:add(F.CRC_OK, buffer(frame_len - ((prime_ht == 1) and 1 or 4)), crc_ok and 1 or 0)
		it:set_generated()
		if sna_used then
			it:append_text(" (SNA " .. sna_used.hex:gsub("(%x%x)", "%1:"):sub(1, -2):lower() .. " from " .. sna_used.src .. ")")
		end
		if not crc_ok then
			it:add_proto_expert_info(ef_bad_crc)
			pinfo.cols['info']:append(" [bad CRC]")
		end
	elseif prime_ht == 0 and ver <= 1 and frame_len >= 5 then
		t_prime:add(buffer(frame_len - 4, 4), "CRC not checked: SNA unknown (set the SNA preference)")
	end
end

udp_table = DissectorTable.get("udp.port")
udp_table:add(7919, prime_proto)
