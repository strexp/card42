package card42.usim;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * MF/DF/EF tree, current-directory/current-EF state and FCP generation.
 *
 * <p>The tree is small and static (ETSI TS 102 221 §8.4): MF 3F00 with
 * EF.DIR/EF.PL/EF.ARR/EF.ICCID and DF.TELECOM 7F10, and ADF USIM 7FFF with the
 * mandatory and first-phase optional EFs (3GPP TS 31.102 §4.2).  Everything is
 * allocated at installation; selection only moves references.
 */
final class UsimFileSystem {

    final UsimFile mf;
    final UsimFile adf;
    final UsimFile telecom;
    private final UsimFile[] all;

    /** Current directory (MF, ADF USIM or DF.TELECOM). */
    UsimFile currentDir;
    /** Current EF, or null right after a DF/ADF/MF selection (TS 102 221 §8.4.1). */
    UsimFile currentEf;
    /** Record pointer within currentEf (0 = not set, 1..N = absolute record). */
    byte currentRecord;
    /** Test profile: PIN1 disabled, so the PIN access condition is satisfied. */
    private boolean pin1Disabled;

    UsimFileSystem() {
        mf = new UsimFile(UsimTags.FID_MF, (short) 0, UsimFile.DF, (byte) 0,
                (short) 0, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM);
        adf = new UsimFile(UsimTags.FID_ADF_USIM, UsimTags.FID_MF, UsimFile.DF, (byte) 0,
                (short) 0, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM);
        telecom = new UsimFile(UsimTags.FID_DF_TELECOM, UsimTags.FID_MF, UsimFile.DF, (byte) 0,
                (short) 0, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM);
        all = new UsimFile[] {
            // MF children (TS 102 221 §13): EF.DIR, EF.PL, EF.ARR, EF.ICCID.
            new UsimFile(UsimTags.FID_MF_DIR, UsimTags.FID_MF, UsimFile.LINEAR_FIXED, (byte) 0,
                    (short) 64, (short) 32, (byte) 2, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_MF_PL, UsimTags.FID_MF, UsimFile.TRANSPARENT, (byte) 0,
                    (short) 2, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_MF_ARR, UsimTags.FID_MF, UsimFile.LINEAR_FIXED, (byte) 0x17,
                    (short) 64, (short) 32, (byte) 2, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_ICCID, UsimTags.FID_MF, UsimFile.TRANSPARENT, (byte) 0,
                    (short) 10, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_NEVER),

            // ADF USIM children (TS 31.102 §4.2).
            new UsimFile(UsimTags.FID_LI, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x02,
                    (short) 8, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_ADF_ARR, UsimTags.FID_ADF_USIM, UsimFile.LINEAR_FIXED, (byte) 0x17,
                    (short) 64, (short) 32, (byte) 2, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_IMSI, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x07,
                    (short) 9, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_KEYS, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x08,
                    (short) 33, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_KEYSPS, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x09,
                    (short) 33, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_UST, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x04,
                    (short) 16, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_SPN, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0,
                    (short) 17, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_AD, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x03,
                    (short) 16, (short) 0, (byte) 0, UsimFile.ACL_ALWAYS, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_ACC, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x06,
                    (short) 2, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_FPLMN, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x0D,
                    (short) 12, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_LOCI, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x0B,
                    (short) 11, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_PSLOCI, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x0C,
                    (short) 14, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_PLMN_WACT, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x0A,
                    (short) 40, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_OPLMN_WACT, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0,
                    (short) 40, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_HPLMN_WACT, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0,
                    (short) 40, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_EHPLMN, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x1D,
                    (short) 24, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
            new UsimFile(UsimTags.FID_EPSLOCI, UsimTags.FID_ADF_USIM, UsimFile.TRANSPARENT, (byte) 0x1E,
                    (short) 18, (short) 0, (byte) 0, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_EPSNSC, UsimTags.FID_ADF_USIM, UsimFile.LINEAR_FIXED, (byte) 0x18,
                    (short) 108, (short) 54, (byte) 2, UsimFile.ACL_PIN1, UsimFile.ACL_PIN1),
            new UsimFile(UsimTags.FID_MSISDN, UsimTags.FID_ADF_USIM, UsimFile.LINEAR_FIXED, (byte) 0,
                    (short) 32, (short) 32, (byte) 1, UsimFile.ACL_PIN1, UsimFile.ACL_ADM),
        };
        currentDir = mf;
        currentEf = null;
        currentRecord = 0;
    }

    void selectMf() {
        currentDir = mf;
        currentEf = null;
        currentRecord = 0;
    }

    void selectAdf() {
        currentDir = adf;
        currentEf = null;
        currentRecord = 0;
    }

    private void select(UsimFile dir, UsimFile ef) {
        currentDir = dir;
        currentEf = ef;
        currentRecord = 0;
    }

    UsimFile file(short fid) {
        for (short i = 0; i < all.length; i++) {
            if (all[i].fid == fid) {
                return all[i];
            }
        }
        return null;
    }

    /** DF/ADF/MF lookup; the directory objects are not part of {@link #all}. */
    private UsimFile directory(short fid) {
        if (fid == UsimTags.FID_MF) {
            return mf;
        }
        if (fid == UsimTags.FID_ADF_USIM) {
            return adf;
        }
        if (fid == UsimTags.FID_DF_TELECOM) {
            return telecom;
        }
        UsimFile f = file(fid);
        return f != null && f.isDf() ? f : null;
    }

    /** True when df contains ef as an immediate child. */
    private boolean isChild(UsimFile dir, UsimFile ef) {
        return ef != null && ef.parent == dir.fid;
    }

    /**
     * SELECT by FID, with the search order of ETSI TS 102 221 §11.1.1.2:
     * immediate children of current DF, parent DF, then children of parent DF.
     * MF and the ADF of the active application are always selectable.
     */
    void selectByFid(short fid) {
        if (fid == UsimTags.FID_MF) {
            selectMf();
            return;
        }
        if (fid == UsimTags.FID_ADF_USIM) {
            selectAdf();
            return;
        }
        UsimFile f = file(fid);
        if (f == null) {
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        }
        if (f.fid == currentDir.fid) {
            // Reselecting the current directory clears the current EF.
            select(f, null);
            return;
        }
        if (isChild(currentDir, f)) {
            select(f.isDf() ? f : currentDir, f.isDf() ? null : f);
            if (f.isDf()) {
                select(f, null);
            }
            return;
        }
        // Parent DF or an EF/DF of the parent DF.
        if (currentDir.fid != UsimTags.FID_MF) {
            UsimFile parent = directory(currentDir.parent);
            if (f.fid == parent.fid) {
                select(parent, null);
                return;
            }
            if (isChild(parent, f)) {
                if (f.isDf()) {
                    select(f, null);
                } else {
                    select(parent, f);
                }
                return;
            }
        }
        ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
    }

    /**
     * SELECT by path (P1=08 from MF, P1=09 from current DF).  Each component is
     * a 2-byte FID; a leading 3F00 (MF) or 7FFF (ADF of the active application)
     * is honoured, as required by ETSI TS 102 221 §8.4.2.
     */
    void selectByPath(byte[] data, short off, short len, boolean fromMf) {
        if (len == 0 || (len & 1) != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        selectMf();
        short p = off;
        short end = (short) (off + len);
        while (p < end) {
            short fid = Util.getShort(data, p);
            if (fid == UsimTags.FID_MF) {
                selectMf();
            } else if (fid == UsimTags.FID_ADF_USIM) {
                selectAdf();
            } else if (fid == UsimTags.FID_DF_TELECOM) {
                currentDir = telecom;
                currentEf = null;
            } else {
                UsimFile f = file(fid);
                if (f == null || !isChild(currentDir, f) || f.isDf()) {
                    ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
                }
                currentEf = f;
                currentRecord = 0;
            }
            p += 2;
        }
    }

    /** Finds an EF by SFI in the current directory (TS 102 221 §8.4.3). */
    UsimFile bySfi(byte sfi) {
        for (short i = 0; i < all.length; i++) {
            UsimFile f = all[i];
            if (!f.isDf() && f.parent == currentDir.fid && f.sfi == sfi) {
                return f;
            }
        }
        return null;
    }

    /** FCP for STATUS / SELECT: EF FCP when an EF is current, else the directory. */
    short writeCurrentFcp(byte[] out, short off, byte[] adfName, short adfNameLen) {
        if (currentEf != null) {
            return currentEf.writeEfFcp(out, off, arrFid(currentDir), (byte) 0x01);
        }
        return writeDirFcp(out, off, adfName, adfNameLen);
    }

    /** STATUS reports the current directory/application, not the current EF. */
    short writeDirFcp(byte[] out, short off, byte[] adfName, short adfNameLen) {
        boolean isAdf = currentDir.fid == UsimTags.FID_ADF_USIM;
        return currentDir.writeDfFcp(out, off, isAdf ? adfName : null,
                isAdf ? adfNameLen : (short) 0, pin1Disabled);
    }

    void setPin1Disabled(boolean disabled) {
        pin1Disabled = disabled;
    }

    static short arrFid(UsimFile dir) {
        return dir.fid == UsimTags.FID_MF ? UsimTags.FID_MF_ARR : UsimTags.FID_ADF_ARR;
    }
}
