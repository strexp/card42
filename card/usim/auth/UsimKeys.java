package card42.usim;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;

/**
 * Subscriber secret material and PIN state.
 *
 * <p>K and OPc are write-only: there is deliberately no getter returning them
 * to the APDU layer.  SQNMS is tracked per TS 33.102 Annex C.2.2 with an array
 * of 32 previously accepted sequence numbers indexed by IND (the low 5 bits of
 * SQN), and the wrap-around guard of Annex C.2.1 (Δ = 2^28).
 */
final class UsimKeys {

    static final byte PIN_LENGTH = (byte) 8;
    private static final short ARRAY_SIZE = (short) 32;
    private static final short SQN_LENGTH = (short) 6;
    /** 2^28 as 6 big-endian bytes. */
    private static final byte[] DELTA = { 0x00, 0x00, 0x00, 0x10, 0x00, 0x00 };

    private final byte[] k = new byte[16];
    private final byte[] op = new byte[16];
    private final byte[] opc = new byte[16];
    private boolean opPresent;
    private final byte[] sqnms = new byte[SQN_LENGTH];
    private final byte[] seqms = new byte[ARRAY_SIZE * SQN_LENGTH];
    private final byte[] diff = new byte[SQN_LENGTH];
    private boolean keyPresent;
    private boolean sqnSet;

    private final OwnerPIN pin1;
    private final OwnerPIN pin2;
    private final OwnerPIN adm;
    boolean pin1Verified;
    boolean pin2Verified;
    boolean admVerified;
    /**
     * Test-profile switch: PIN1 is disabled, so the PIN1 access condition is
     * satisfied without a VERIFY (TS 102 221 §9.5.2).  Persistent, not session.
     */
    private boolean pin1Disabled;
    private boolean pin2Disabled;

    UsimKeys() {
        pin1 = new OwnerPIN((byte) 3, PIN_LENGTH);
        pin2 = new OwnerPIN((byte) 3, PIN_LENGTH);
        adm = new OwnerPIN((byte) 3, PIN_LENGTH);
    }

    void setKey(byte[] value, short off) {
        Util.arrayCopyNonAtomic(value, off, k, (short) 0, (short) k.length);
        keyPresent = true;
    }

    /** K as a reference for the Milenage engine only; never returned by a command. */
    byte[] keyForCrypto() {
        if (!keyPresent) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        return k;
    }

    void setOp(byte[] value, short off) {
        Util.arrayCopyNonAtomic(value, off, op, (short) 0, (short) op.length);
        opPresent = true;
    }

    byte[] op() {
        return op;
    }

    boolean hasOp() {
        return opPresent;
    }

    private boolean opcPresent;

    void setOpc(byte[] value, short off) {
        Util.arrayCopyNonAtomic(value, off, opc, (short) 0, (short) opc.length);
        opcPresent = true;
    }

    boolean hasOpc() {
        return opcPresent;
    }

    /** OPc, used only to load the Milenage engine after personalization. */
    byte[] opc() {
        return opc;
    }

    void setSqn(byte[] value, short off) {
        Util.arrayCopyNonAtomic(value, off, sqnms, (short) 0, SQN_LENGTH);
        sqnSet = true;
        // The IND-indexed array starts empty except for the initial counter, so a
        // first vector generated from that counter is accepted once.
        Util.arrayFillNonAtomic(seqms, (short) 0, (short) seqms.length, (byte) 0);
    }

    /** Verification state of a PIN reference (TS 102 221 §11.1.9). */
    private OwnerPIN pin(byte ref) {
        switch (ref) {
        case UsimTags.REF_PIN1:
            return pin1;
        case UsimTags.REF_PIN2:
            return pin2;
        case UsimTags.REF_ADM:
            return adm;
        default:
            return null;
        }
    }

    void updatePin(byte ref, byte[] value, short off, short len) {
        OwnerPIN p = pin(ref);
        if (p == null) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        p.update(value, off, (byte) len);
    }

    void resetSession() {
        // Only the session-scoped verification flags are cleared.  OwnerPIN's
        // own retry counters must survive application selection so that a card
        // reset cannot be used to bypass the PIN retry limit.
        pin1Verified = false;
        pin2Verified = false;
        admVerified = false;
    }

    boolean isVerified(byte ref) {
        switch (ref) {
        case UsimTags.REF_PIN1:
            return pin1Verified;
        case UsimTags.REF_PIN2:
            return pin2Verified;
        case UsimTags.REF_ADM:
            return admVerified;
        default:
            return false;
        }
    }

    void setPin1Disabled(boolean disabled) {
        pin1Disabled = disabled;
    }

    void setPin2Disabled(boolean disabled) {
        pin2Disabled = disabled;
    }

    /** True when the PIN1 access condition is satisfied (disabled or verified). */
    boolean pin1AccessGranted() {
        return pin1Disabled || pin1Verified;
    }

    /** True when the PIN2 access condition is satisfied (disabled or verified). */
    boolean pin2AccessGranted() {
        return pin2Disabled || pin2Verified;
    }

    /** Retry counter of a PIN reference (TS 102 221 §11.1.9.1.2). */
    short triesRemaining(byte ref) {
        OwnerPIN p = pin(ref);
        return p == null ? 0 : p.getTriesRemaining();
    }

    /** VERIFY PIN; throws 63Cx on mismatch and 6983 once blocked. */
    void verify(byte ref, byte[] value, short off, short len) {
        OwnerPIN p = pin(ref);
        if (p == null) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        if (p.getTriesRemaining() == 0) {
            ISOException.throwIt((short) 0x6983);
        }
        boolean ok = p.check(value, off, (byte) len);
        if (!ok) {
            ISOException.throwIt((short) (0x63C0 | p.getTriesRemaining()));
        }
        switch (ref) {
        case UsimTags.REF_PIN1:
            pin1Verified = true;
            break;
        case UsimTags.REF_PIN2:
            pin2Verified = true;
            break;
        default:
            admVerified = true;
            break;
        }
    }

    // --- SQN window (TS 33.102 Annex C.2.1 / C.2.2) -------------------------

    private static short compare(byte[] a, short aOff, byte[] b, short bOff) {
        return Util.arrayCompare(a, aOff, b, bOff, SQN_LENGTH);
    }

    /** out = a - b, with a >= b (48-bit big-endian subtraction). */
    private static void subtract(byte[] a, short aOff, byte[] b, short bOff,
                                 byte[] out, short outOff) {
        short borrow = 0;
        for (short i = SQN_LENGTH - 1; i >= 0; i--) {
            short v = (short) ((a[(short) (aOff + i)] & 0xFF)
                    - (b[(short) (bOff + i)] & 0xFF) - borrow);
            borrow = (short) (v < 0 ? 1 : 0);
            out[(short) (outOff + i)] = (byte) (v & 0xFF);
        }
    }

    /**
     * Applies the freshness rules to a candidate SQN and updates state on
     * success.  Returns false on a synchronisation failure (the caller emits
     * AUTS using the unchanged highest counter).
     */
    boolean acceptSqn(byte[] sqn) {
        if (sqnSet && compare(sqn, (short) 0, sqnms, (short) 0) > 0) {
            subtract(sqn, (short) 0, sqnms, (short) 0, diff, (short) 0);
            if (compare(diff, (short) 0, DELTA, (short) 0) > 0) {
                return false;
            }
        }
        short ind = (short) (sqn[5] & 0x1F);
        short slot = (short) (ind * SQN_LENGTH);
        if (compare(sqn, (short) 0, seqms, slot) <= 0) {
            return false;
        }
        Util.arrayCopyNonAtomic(sqn, (short) 0, seqms, slot, SQN_LENGTH);
        if (compare(sqn, (short) 0, sqnms, (short) 0) > 0 || !sqnSet) {
            Util.arrayCopyNonAtomic(sqn, (short) 0, sqnms, (short) 0, SQN_LENGTH);
            sqnSet = true;
        }
        return true;
    }

    /** Highest previously accepted SQN, used to build AUTS. */
    byte[] sqnms() {
        return sqnms;
    }
}
