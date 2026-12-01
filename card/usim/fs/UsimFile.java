package card42.usim;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * One UICC file (DF/ADF or EF) with storage allocated at installation.
 *
 * <p>Sizes and structures follow ETSI TS 102 221 §8.4/§11.1.1 and 3GPP
 * TS 31.102 §4.  An EF's data array is created once during applet installation
 * and personalized in place, so no command path allocates, and the FCP writer
 * is allocation-free (docs/specs/common/risks.md §2).
 */
final class UsimFile {

    static final byte DF = 0;
    static final byte TRANSPARENT = 1;
    static final byte LINEAR_FIXED = 2;

    static final byte ACL_ALWAYS = 0;
    static final byte ACL_PIN1 = 1;
    static final byte ACL_ADM = 2;
    static final byte ACL_NEVER = 3;

    /** MF proprietary information (80 UICC characteristics, 87 supported commands). */
    private static final byte[] MF_INFO = { (byte) 0x80, 0x01, 0x01, (byte) 0x87, 0x01, 0x00 };
    /** C6 PS template: PIN1/PIN2/ADM key references (TS 102 221 §9.5.2). */
    private static final byte[] PIN_STATUS_ENABLED = {
        (byte) 0x90, 0x01, (byte) 0x80,
        (byte) 0x83, 0x01, 0x01,
        (byte) 0x83, 0x01, (byte) 0x81,
        (byte) 0x83, 0x01, (byte) 0x82
    };
    /** Same template with PS_DO bit 8 clear: PIN1 disabled for test profiles. */
    private static final byte[] PIN_STATUS_DISABLED = {
        (byte) 0x90, 0x01, (byte) 0x00,
        (byte) 0x83, 0x01, 0x01,
        (byte) 0x83, 0x01, (byte) 0x81,
        (byte) 0x83, 0x01, (byte) 0x82
    };

    final short fid;
    final short parent;
    final byte structure;
    final byte sfi;
    final byte readAcl;
    final byte updateAcl;
    final short recordLength;
    final byte recordCount;
    final byte[] data;
    /** Records marked invalid by personalization are excluded from READ RECORD. */
    byte invalidated;

    UsimFile(short fid, short parent, byte structure, byte sfi, short size,
             short recordLength, byte recordCount, byte readAcl, byte updateAcl) {
        this.fid = fid;
        this.parent = parent;
        this.structure = structure;
        this.sfi = sfi;
        this.recordLength = recordLength;
        this.recordCount = recordCount;
        this.readAcl = readAcl;
        this.updateAcl = updateAcl;
        data = structure == DF ? null : new byte[size];
    }

    boolean isDf() {
        return structure == DF;
    }

    boolean isRecord() {
        return structure == LINEAR_FIXED;
    }

    short size() {
        return data == null ? (short) 0 : (short) data.length;
    }

    /** Byte offset of a 1-based record; caller has already range-checked rec. */
    short recordOffset(byte rec) {
        return (short) ((short) (rec - 1) * recordLength);
    }

    /**
     * FCP template for a DF/ADF, TLV order per ETSI TS 102 221 Table 11.3:
     * 82 file descriptor, 83 FID, 84 DF name (ADF), A5 proprietary (MF),
     * 8A life cycle, 8B security attributes (EF.ARR reference), C6 PIN status.
     */
    short writeDfFcp(byte[] out, short off, byte[] name, short nameLen,
                     boolean pin1Disabled) {
        short p = off;
        out[p++] = (byte) 0x62;
        short lenOff = p++;
        p = tlv2(out, p, (byte) 0x82, (byte) 0x38, (byte) 0x21);
        p = tlv2(out, p, (byte) 0x83, (byte) (fid >>> 8), (byte) fid);
        if (name != null && nameLen > 0) {
            p = tlv(out, p, (byte) 0x84, name, (short) 0, nameLen);
        }
        if (fid == UsimTags.FID_MF) {
            p = tlv(out, p, (byte) 0xA5, MF_INFO, (short) 0, (short) MF_INFO.length);
        }
        p = tlv1(out, p, (byte) 0x8A, (byte) 0x05);
        p = tlvArr(out, p, UsimTags.FID_MF_ARR, (byte) 0x01);
        byte[] pinStatus = pin1Disabled ? PIN_STATUS_DISABLED : PIN_STATUS_ENABLED;
        p = tlv(out, p, (byte) 0xC6, pinStatus, (short) 0, (short) pinStatus.length);
        out[lenOff] = (byte) (p - lenOff - 1);
        return p;
    }

    /**
     * FCP template for an EF, TLV order per ETSI TS 102 221 Table 11.4:
     * 82, 83, 8A, 8B, 80 size, 81 total size, 88 SFI (present only when the
     * file has no short identifier).
     */
    short writeEfFcp(byte[] out, short off, short arrFid, byte arrRecord) {
        short p = off;
        out[p++] = (byte) 0x62;
        short lenOff = p++;
        if (structure == TRANSPARENT) {
            p = tlv2(out, p, (byte) 0x82, (byte) 0x01, (byte) 0x21);
        } else {
            p = tlv5(out, p, (byte) 0x82, (byte) 0x02, (byte) 0x21,
                    (byte) (recordLength >>> 8), (byte) recordLength, recordCount);
        }
        p = tlv2(out, p, (byte) 0x83, (byte) (fid >>> 8), (byte) fid);
        p = tlv1(out, p, (byte) 0x8A, (byte) 0x05);
        p = tlvArr(out, p, arrFid, arrRecord);
        short size = size();
        p = tlv2(out, p, (byte) 0x80, (byte) (size >>> 8), (byte) size);
        p = tlv2(out, p, (byte) 0x81, (byte) (size >>> 8), (byte) size);
        if (sfi == 0) {
            p = tlv(out, p, (byte) 0x88, NO_BYTES, (short) 0, (short) 0);
        } else {
            p = tlv1(out, p, (byte) 0x88, (byte) (sfi << 3));
        }
        out[lenOff] = (byte) (p - lenOff - 1);
        return p;
    }

    /** The FCP of a not shareable DF/ADF: file descriptor byte 0x38. */
    private static final byte[] NO_BYTES = new byte[0];

    private static short tlv(byte[] out, short off, byte tag, byte[] value,
                             short valueOff, short valueLen) {
        out[off++] = tag;
        out[off++] = (byte) valueLen;
        Util.arrayCopyNonAtomic(value, valueOff, out, off, valueLen);
        return (short) (off + valueLen);
    }

    private static short tlv1(byte[] out, short off, byte tag, byte v) {
        out[off] = tag;
        out[(short) (off + 1)] = 1;
        out[(short) (off + 2)] = v;
        return (short) (off + 3);
    }

    private static short tlv2(byte[] out, short off, byte tag, byte v1, byte v2) {
        out[off] = tag;
        out[(short) (off + 1)] = 2;
        out[(short) (off + 2)] = v1;
        out[(short) (off + 3)] = v2;
        return (short) (off + 4);
    }

    private static short tlv5(byte[] out, short off, byte tag, byte v1, byte v2,
                              byte v3, byte v4, byte v5) {
        out[off] = tag;
        out[(short) (off + 1)] = 5;
        out[(short) (off + 2)] = v1;
        out[(short) (off + 3)] = v2;
        out[(short) (off + 4)] = v3;
        out[(short) (off + 5)] = v4;
        out[(short) (off + 6)] = v5;
        return (short) (off + 7);
    }

    /** 8B security attributes: EF.ARR reference (file id + record number). */
    private static short tlvArr(byte[] out, short off, short arrFid, byte record) {
        out[off] = (byte) 0x8B;
        out[(short) (off + 1)] = 3;
        out[(short) (off + 2)] = (byte) (arrFid >>> 8);
        out[(short) (off + 3)] = (byte) arrFid;
        out[(short) (off + 4)] = record;
        return (short) (off + 5);
    }

    /**
     * Enforces a file access condition.  ALW is always satisfied; PIN is
     * satisfied by a verified PIN1 or by a test profile with PIN1 disabled;
     * ADM requires a verified ADM; NEV is never satisfied.
     * Failure returns 6982 (security status not satisfied), TS 102 221 §10.2.1.4.
     */
    static void requireAccess(byte acl, boolean pin1Access, boolean admVerified) {
        boolean ok;
        switch (acl) {
        case ACL_ALWAYS:
            return;
        case ACL_PIN1:
            ok = pin1Access;
            break;
        case ACL_ADM:
            ok = admVerified;
            break;
        default:
            ok = false;
            break;
        }
        if (!ok) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }
}
