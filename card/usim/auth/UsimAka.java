package card42.usim;

import card42.common.ConstantTime;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/** 3G/EPS/5G AUTHENTICATE (3GPP TS 31.102 §7.1.1.1 / §7.1.2.1).
 *
 * <p>Successful response: {@code DB 08 RES 10 CK 10 IK} (44 bytes, no KC since
 * GSM Access service n°27 is not declared).  Synchronisation failure:
 * {@code DC 0E AUTS} with AUTS = (SQNMS xor f5*) || MAC-S (14 bytes).
 * MAC mismatch returns 9862 (TS 31.102 §7.3.1).
 */
final class UsimAka {

    private static final short RESPONSE_LENGTH = (short) 44;
    private static final short AUTS_LENGTH = (short) 14;

    private final UsimKeys keys;
    private final Milenage milenage;
    private final UsimFile keysEf;
    private final UsimFile keysPsEf;
    private final byte[] ak = new byte[6];
    private final byte[] sqn = new byte[6];
    private final byte[] amf = new byte[2];
    private final byte[] out = new byte[Milenage.OUTPUT_LENGTH];
    private final byte[] zeroAmf = new byte[2];
    private byte ksi;

    UsimAka(UsimKeys keys, Milenage milenage, UsimFileSystem fs) {
        this.keys = keys;
        this.milenage = milenage;
        keysEf = fs.file(UsimTags.FID_KEYS);
        keysPsEf = fs.file(UsimTags.FID_KEYSPS);
        ksi = 1;
    }

    /** Loads OPc on first use; derives it from OP when only OP was personalized. */
    void loadOpc() {
        if (keys.hasOpc()) {
            milenage.setOpc(keys.opc(), (short) 0);
        } else if (keys.hasOp()) {
            milenage.deriveOpc(keys.keyForCrypto(), (short) 0, keys.op(), (short) 0);
            keys.setOpc(milenage.opc(), (short) 0);
        }
    }

    /**
     * Processes one AUTHENTICATE command body ({@code 10 RAND 10 AUTN}).
     * Returns the response length written at out/outOff.
     */
    short process(byte[] data, short off, short len, byte[] out, short outOff) {
        if (len != 34 || data[off] != 0x10 || data[(short) (off + 17)] != 0x10) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        Util.arrayCopyNonAtomic(data, (short) (off + 1), lastRand, (short) 0, (short) 16);
        milenage.computeAk(keys.keyForCrypto(), (short) 0, data, (short) (off + 1), ak, (short) 0);
        for (short i = 0; i < 6; i++) {
            sqn[i] = (byte) (data[(short) (off + 18 + i)] ^ ak[i]);
        }
        amf[0] = data[(short) (off + 24)];
        amf[1] = data[(short) (off + 25)];
        milenage.computeWithOpc(keys.keyForCrypto(), (short) 0, data, (short) (off + 1),
                sqn, (short) 0, amf, (short) 0, this.out, (short) 0);
        if (!ConstantTime.equals(this.out, Milenage.MAC_A_OUT, data, (short) (off + 26), (short) 8)) {
            ISOException.throwIt(UsimTags.SW_AUTH_INCORRECT_MAC);
        }
        if (!keys.acceptSqn(sqn)) {
            return synchronisationFailure(out, outOff);
        }
        storeSessionKeys();
        return success(out, outOff);
    }

    /** AUTS uses the current SQNMS and a dummy AMF of zero (TS 31.102 §7.1.1.1). */
    private short synchronisationFailure(byte[] out, short outOff) {
        milenage.computeWithOpc(keys.keyForCrypto(), (short) 0, lastRand, (short) 0,
                keys.sqnms(), (short) 0, zeroAmf, (short) 0, this.out, (short) 0);
        out[outOff] = (byte) 0xDC;
        out[(short) (outOff + 1)] = (byte) AUTS_LENGTH;
        for (short i = 0; i < 6; i++) {
            out[(short) (outOff + 2 + i)] =
                    (byte) (keys.sqnms()[i] ^ this.out[(short) (Milenage.AK_STAR_OUT + i)]);
        }
        Util.arrayCopyNonAtomic(this.out, Milenage.MAC_S_OUT, out, (short) (outOff + 8), (short) 8);
        return (short) (AUTS_LENGTH + 2);
    }

    private short success(byte[] out, short outOff) {
        out[outOff] = (byte) 0xDB;
        out[(short) (outOff + 1)] = 8;
        Util.arrayCopyNonAtomic(this.out, Milenage.RES_OUT, out, (short) (outOff + 2), (short) 8);
        out[(short) (outOff + 10)] = 16;
        Util.arrayCopyNonAtomic(this.out, Milenage.CK_OUT, out, (short) (outOff + 11), (short) 16);
        out[(short) (outOff + 27)] = 16;
        Util.arrayCopyNonAtomic(this.out, Milenage.IK_OUT, out, (short) (outOff + 28), (short) 16);
        return RESPONSE_LENGTH;
    }

    /** EF.Keys / EF.KeysPS: KSI || CK || IK (3GPP TS 31.102 §4.2.3/§4.2.4). */
    private void storeSessionKeys() {
        store(keysEf);
        store(keysPsEf);
        ksi = (byte) ((ksi % 7) + 1);
    }

    private void store(UsimFile ef) {
        ef.data[0] = ksi;
        Util.arrayCopyNonAtomic(out, Milenage.CK_OUT, ef.data, (short) 1, (short) 16);
        Util.arrayCopyNonAtomic(out, Milenage.IK_OUT, ef.data, (short) 17, (short) 16);
    }

    /** RAND of the command being processed (needed if a resync is required). */
    private byte[] lastRand = new byte[16];
}
