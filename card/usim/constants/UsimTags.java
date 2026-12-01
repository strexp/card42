package card42.usim;

/** USIM identifiers, DGI assignments and status words (ETSI/3GPP). */
final class UsimTags {

    private UsimTags() {
    }

    // Directory identifiers (ETSI TS 102 221 §8.3, 3GPP TS 31.102 §3).
    static final short FID_MF = (short) 0x3F00;
    static final short FID_DF_TELECOM = (short) 0x7F10;
    static final short FID_ADF_USIM = (short) 0x7FFF;

    // MF-level EFs (ETSI TS 102 221 §13).
    static final short FID_MF_DIR = (short) 0x2F00;
    static final short FID_MF_PL = (short) 0x2F05;
    static final short FID_MF_ARR = (short) 0x2F06;
    static final short FID_ICCID = (short) 0x2FE2;

    // ADF USIM EFs (3GPP TS 31.102 §4.2).
    static final short FID_LI = (short) 0x6F05;
    static final short FID_ADF_ARR = (short) 0x6F06;
    static final short FID_IMSI = (short) 0x6F07;
    static final short FID_KEYS = (short) 0x6F08;
    static final short FID_KEYSPS = (short) 0x6F09;
    static final short FID_UST = (short) 0x6F38;
    static final short FID_SPN = (short) 0x6F46;
    static final short FID_AD = (short) 0x6FAD;
    static final short FID_ACC = (short) 0x6F78;
    static final short FID_FPLMN = (short) 0x6F7B;
    static final short FID_LOCI = (short) 0x6F7E;
    static final short FID_PSLOCI = (short) 0x6F73;
    static final short FID_PLMN_WACT = (short) 0x6F60;
    static final short FID_OPLMN_WACT = (short) 0x6F61;
    static final short FID_HPLMN_WACT = (short) 0x6F62;
    static final short FID_EHPLMN = (short) 0x6FD9;
    static final short FID_EPSLOCI = (short) 0x6FE3;
    static final short FID_EPSNSC = (short) 0x6FE4;
    static final short FID_MSISDN = (short) 0x6F40;

    // Instructions used by the applet.
    static final byte INS_SELECT = (byte) 0xA4;
    static final byte INS_STATUS = (byte) 0xC2;
    static final byte INS_READ_BINARY = (byte) 0xB0;
    static final byte INS_UPDATE_BINARY = (byte) 0xD6;
    static final byte INS_READ_RECORD = (byte) 0xB2;
    static final byte INS_UPDATE_RECORD = (byte) 0xDC;
    static final byte INS_GET_RESPONSE = (byte) 0xC0;
    static final byte INS_VERIFY = (byte) 0x20;
    static final byte INS_AUTHENTICATE = (byte) 0x88;

    // PIN key references (ETSI TS 102 221 §11.1.9).
    static final byte REF_PIN1 = (byte) 0x01;
    static final byte REF_PIN2 = (byte) 0x81;
    static final byte REF_ADM = (byte) 0x82;

    // USIM status words (3GPP TS 31.102 §7.3.1).
    static final short SW_AUTH_INCORRECT_MAC = (short) 0x9862;
    static final short SW_AUTH_CONTEXT_UNSUPPORTED = (short) 0x9864;

    // AUTHENTICATE context selector (TS 31.102 Table 7.1.2-1): 3G/EPS/5G.
    static final byte AUTH_CONTEXT_3G = (byte) 0x81;

    // Project personalization DGIs (private, see docs/specs/usim/).
    static final short DGI_ICCID = (short) 0xE001;
    static final short DGI_IMSI = (short) 0xE002;
    static final short DGI_KEY_K = (short) 0xE003;
    static final short DGI_KEY_OP = (short) 0xE004;
    static final short DGI_KEY_OPC = (short) 0xE005;
    static final short DGI_PIN1 = (short) 0xE006;
    static final short DGI_PIN2 = (short) 0xE007;
    static final short DGI_ADM = (short) 0xE008;
    static final short DGI_SQN = (short) 0xE009;
    static final short DGI_SPN = (short) 0xE00A;
    static final short DGI_AD = (short) 0xE00B;
    static final short DGI_UST = (short) 0xE00C;
    static final short DGI_ACC = (short) 0xE00D;
    static final short DGI_FPLMN = (short) 0xE00E;
    static final short DGI_LOCI = (short) 0xE00F;
    static final short DGI_PSLOCI = (short) 0xE010;
    static final short DGI_PLMN_WACT = (short) 0xE011;
    static final short DGI_OPLMN_WACT = (short) 0xE012;
    static final short DGI_HPLMN_WACT = (short) 0xE013;
    static final short DGI_EHPLMN = (short) 0xE014;
    static final short DGI_EPSLOCI = (short) 0xE015;
    static final short DGI_EPSNSC = (short) 0xE016;
    static final short DGI_MSISDN = (short) 0xE017;
    static final short DGI_LI = (short) 0xE018;
    static final short DGI_PL = (short) 0xE019;
    static final short DGI_DIR_RECORD = (short) 0xE01A;
    static final short DGI_ARR_RECORD = (short) 0xE01B;
    /** Last DGI of a complete personalization; value must be empty. */
    static final short DGI_FINALIZE = (short) 0xE0FF;

    /** USIM service-table bit indices (3GPP TS 31.102 §4.2.8). */
    static final byte UST_SERVICE_SPN = (byte) 19;
    static final byte UST_SERVICE_PLMN_WACT = (byte) 20;
    static final byte UST_SERVICE_MSISDN = (byte) 21;
    static final byte UST_SERVICE_MANDATORY_33 = (byte) 33;
    static final byte UST_SERVICE_OPLMN_WACT = (byte) 42;
    static final byte UST_SERVICE_HPLMN_WACT = (byte) 43;
    static final byte UST_SERVICE_EHPLMN = (byte) 71;
    static final byte UST_SERVICE_EPS = (byte) 85;
}
