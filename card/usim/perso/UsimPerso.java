package card42.usim;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * Personalization sink for the GlobalPlatform Personalization interface.
 *
 * <p>A DGI value can span several STORE DATA blocks.  USIM values are small
 * (≤200 bytes, all standard EF bodies plus the USIM service table), so the
 * current value is accumulated in one persistent buffer and applied atomically
 * at the end of the DGI.  Secret DGIs are never reflected in a response or in a
 * readable EF: only their presence flags are kept.
 */
final class UsimPerso {

    private static final byte HEADER = 0;
    private static final byte VALUE = 1;
    private static final short MAX_VALUE = (short) 200;

    private final UsimFileSystem fs;
    private final UsimKeys keys;
    private final Milenage milenage;

    private final byte[] header = new byte[5];
    private short headerLen;
    private byte state;
    private short dgi;
    private short remaining;

    private final byte[] value = new byte[MAX_VALUE];
    private short valueLength;

    private boolean haveK;
    private boolean haveOpc;
    private boolean haveImsi;
    private boolean haveIccid;
    private boolean haveFinalize;

    UsimPerso(UsimFileSystem fs, UsimKeys keys, Milenage milenage) {
        this.fs = fs;
        this.keys = keys;
        this.milenage = milenage;
        // A PIN is enabled only when its DGI arrives; an omitted @pin1/@pin2
        // personalization therefore leaves that PIN disabled (TS 102 221 §9.5.2).
        keys.setPin1Disabled(true);
        keys.setPin2Disabled(true);
        fs.setPin1Disabled(true);
        reset();
    }

    void reset() {
        state = HEADER;
        headerLen = 0;
        dgi = 0;
        remaining = 0;
        valueLength = 0;
    }

    /** True after DGI.FINALIZE arrived with every mandatory value present. */
    boolean isReady() {
        return haveK && haveOpc && haveImsi && haveIccid && haveFinalize;
    }

    void feed(byte[] buf, short off, short len) {
        short p = off;
        short end = (short) (off + len);
        while (p < end) {
            if (state == VALUE) {
                short n = (short) (end - p);
                if (n > remaining) {
                    n = remaining;
                }
                Util.arrayCopyNonAtomic(buf, p, value, valueLength, n);
                valueLength += n;
                p += n;
                remaining -= n;
                if (remaining == 0) {
                    apply();
                    state = HEADER;
                    headerLen = 0;
                    valueLength = 0;
                }
                continue;
            }
            header[headerLen++] = buf[p++];
            if (headerLen == 2) {
                dgi = Util.getShort(header, (short) 0);
            } else if (headerLen == 3) {
                short first = (short) (header[2] & 0xFF);
                if (first != 0xFF) {
                    begin(first);
                }
            } else if (headerLen == 5) {
                begin(Util.getShort(header, (short) 3));
            }
        }
    }

    private void begin(short length) {
        if (length < 0 || length > MAX_VALUE) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        headerLen = 0;
        valueLength = 0;
        if (length == 0) {
            apply();
            state = HEADER;
            return;
        }
        remaining = length;
        state = VALUE;
    }

    /** Refuses a sequence that ends in the middle of a DGI or before FINALIZE. */
    void finish() {
        if (state != HEADER) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (!isReady()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    // --- Application of one complete DGI ------------------------------------

    private void apply() {
        switch (dgi) {
        case UsimTags.DGI_KEY_K:
            require((short) 16);
            keys.setKey(value, (short) 0);
            haveK = true;
            return;
        case UsimTags.DGI_KEY_OP:
            require((short) 16);
            // No crypto here: personalization runs in the Security Domain's
            // context, so OPc is derived on first use after applet selection.
            keys.setOp(value, (short) 0);
            haveOpc = true;
            return;
        case UsimTags.DGI_KEY_OPC:
            require((short) 16);
            keys.setOpc(value, (short) 0);
            haveOpc = true;
            return;
        case UsimTags.DGI_PIN1:
            keys.updatePin(UsimTags.REF_PIN1, value, (short) 0, valueLength);
            keys.setPin1Disabled(false);
            fs.setPin1Disabled(false);
            return;
        case UsimTags.DGI_PIN2:
            keys.updatePin(UsimTags.REF_PIN2, value, (short) 0, valueLength);
            keys.setPin2Disabled(false);
            return;
        case UsimTags.DGI_ADM:
            keys.updatePin(UsimTags.REF_ADM, value, (short) 0, valueLength);
            return;
        case UsimTags.DGI_SQN:
            require((short) 6);
            keys.setSqn(value, (short) 0);
            return;
        case UsimTags.DGI_FINALIZE:
            if (valueLength != 0) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            haveFinalize = true;
            return;
        default:
            break;
        }
        UsimFile ef = fileFor(dgi);
        if (ef == null) {
            ISOException.throwIt((short) 0x6A88);
        }
        if (isRecordDgi(dgi)) {
            if (valueLength != (short) (ef.recordLength + 1)) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            byte rec = value[0];
            if (rec < 1 || rec > ef.recordCount) {
                ISOException.throwIt((short) 0x6A83);
            }
            Util.arrayCopyNonAtomic(value, (short) 1, ef.data, ef.recordOffset(rec), ef.recordLength);
            return;
        }
        if (dgi == UsimTags.DGI_IMSI && valueLength != 9
                || dgi == UsimTags.DGI_ICCID && valueLength != 10
                || dgi == UsimTags.DGI_PL && valueLength != 2) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (valueLength > ef.size()) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        // A transparent EF is rewritten from offset zero; trailing bytes keep
        // their previous value when a shorter value is supplied.
        Util.arrayCopyNonAtomic(value, (short) 0, ef.data, (short) 0, valueLength);
        if (dgi == UsimTags.DGI_IMSI) {
            haveImsi = true;
        } else if (dgi == UsimTags.DGI_ICCID) {
            haveIccid = true;
        }
    }

    private void require(short length) {
        if (valueLength != length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
    }

    private static boolean isRecordDgi(short dgi) {
        return dgi == UsimTags.DGI_DIR_RECORD || dgi == UsimTags.DGI_ARR_RECORD
                || dgi == UsimTags.DGI_EPSNSC || dgi == UsimTags.DGI_MSISDN;
    }

    private UsimFile fileFor(short dgi) {
        switch (dgi) {
        case UsimTags.DGI_ICCID: return fs.file(UsimTags.FID_ICCID);
        case UsimTags.DGI_IMSI: return fs.file(UsimTags.FID_IMSI);
        case UsimTags.DGI_SPN: return fs.file(UsimTags.FID_SPN);
        case UsimTags.DGI_AD: return fs.file(UsimTags.FID_AD);
        case UsimTags.DGI_UST: return fs.file(UsimTags.FID_UST);
        case UsimTags.DGI_ACC: return fs.file(UsimTags.FID_ACC);
        case UsimTags.DGI_FPLMN: return fs.file(UsimTags.FID_FPLMN);
        case UsimTags.DGI_LOCI: return fs.file(UsimTags.FID_LOCI);
        case UsimTags.DGI_PSLOCI: return fs.file(UsimTags.FID_PSLOCI);
        case UsimTags.DGI_PLMN_WACT: return fs.file(UsimTags.FID_PLMN_WACT);
        case UsimTags.DGI_OPLMN_WACT: return fs.file(UsimTags.FID_OPLMN_WACT);
        case UsimTags.DGI_HPLMN_WACT: return fs.file(UsimTags.FID_HPLMN_WACT);
        case UsimTags.DGI_EHPLMN: return fs.file(UsimTags.FID_EHPLMN);
        case UsimTags.DGI_EPSLOCI: return fs.file(UsimTags.FID_EPSLOCI);
        case UsimTags.DGI_EPSNSC: return fs.file(UsimTags.FID_EPSNSC);
        case UsimTags.DGI_MSISDN: return fs.file(UsimTags.FID_MSISDN);
        case UsimTags.DGI_LI: return fs.file(UsimTags.FID_LI);
        case UsimTags.DGI_PL: return fs.file(UsimTags.FID_MF_PL);
        case UsimTags.DGI_DIR_RECORD: return fs.file(UsimTags.FID_MF_DIR);
        case UsimTags.DGI_ARR_RECORD: return fs.file(UsimTags.FID_MF_ARR);
        default: return null;
        }
    }
}
