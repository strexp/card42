package card42.usim;

import card42.common.TransientBuffers;

import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.KeyBuilder;
import javacardx.crypto.Cipher;

/** 3GPP TS 35.206 §4 MILENAGE f1, f1*, f2, f3, f4, f5 and f5*.
 *
 * <p>This is deliberately a small, stateless computation core for the phase-0
 * feasibility gate.  The caller supplies K, OP, RAND, SQN and AMF for each
 * invocation; subscriber-key storage and the USIM AUTHENTICATE state machine
 * belong to the later implementation phases.
 *
 * <p>Input layout (56 bytes): K[16] || OP[16] || RAND[16] || SQN[6] || AMF[2].
 * Output layout (84 bytes): OPC[16] || MAC-A[8] || MAC-S[8] || RES[8] ||
 * AK(f5)[6] || CK[16] || IK[16] || AK(f5*)[6].  OPC is returned only so a host
 * test can check the derivation independently; a production USIM command must
 * not expose it.
 */
final class Milenage {

    static final short INPUT_LENGTH = (short) 56;
    static final short OUTPUT_LENGTH = (short) 84;

    private static final short BLOCK = (short) 16;
    private static final short K_OFF = (short) 0;
    private static final short OP_OFF = (short) 16;
    private static final short RAND_OFF = (short) 32;
    private static final short SQN_OFF = (short) 48;
    private static final short AMF_OFF = (short) 54;

    static final short OPC_OUT = (short) 0;
    static final short MAC_A_OUT = (short) 16;
    static final short MAC_S_OUT = (short) 24;
    static final short RES_OUT = (short) 32;
    static final short AK_OUT = (short) 40;
    static final short CK_OUT = (short) 46;
    static final short IK_OUT = (short) 62;
    static final short AK_STAR_OUT = (short) 78;

    private final AESKey key;
    private final Cipher aes;
    private final byte[] opc;
    private final byte[] temp;
    private final byte[] base;
    private final byte[] out;

    Milenage() {
        key = (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES,
                KeyBuilder.LENGTH_AES_128, false);
        aes = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_ECB_NOPAD, false);
        opc = TransientBuffers.makeByteArray(BLOCK);
        temp = TransientBuffers.makeByteArray(BLOCK);
        base = TransientBuffers.makeByteArray(BLOCK);
        out = TransientBuffers.makeByteArray(BLOCK);
    }

    /** Derives OPC = OP xor E[OP]K and keeps it for subsequent authentications. */
    void deriveOpc(byte[] k, short kOff, byte[] op, short opOff) {
        key.setKey(k, kOff);
        encrypt(op, opOff, out, (short) 0);
        for (short i = 0; i < BLOCK; i++) {
            opc[i] = (byte) (out[i] ^ op[(short) (opOff + i)]);
        }
    }

    /** The derived OPC (16 bytes); valid after {@link #deriveOpc}. */
    byte[] opc() {
        return opc;
    }

    /** Installs an already known OPc (personalization supplies OP or OPc). */
    void setOpc(byte[] value, short off) {
        Util.arrayCopyNonAtomic(value, off, opc, (short) 0, BLOCK);
    }

    /** Packed phase-0 probe form: K||OP||RAND||SQN||AMF at inputOff (56 bytes). */
    void compute(byte[] input, short inputOff, byte[] output, short outputOff) {
        deriveOpc(input, (short) (inputOff + K_OFF), input, (short) (inputOff + OP_OFF));
        computeWithOpc(input, (short) (inputOff + K_OFF), input, (short) (inputOff + RAND_OFF),
                input, (short) (inputOff + SQN_OFF), input, (short) (inputOff + AMF_OFF),
                output, outputOff);
    }

    /**
     * f5 only: the 6-byte anonymity key for a RAND, with the current OPC.
     * Saves the four extra AES blocks AUTHENTICATE would otherwise need before
     * the SQN is known.
     */
    void computeAk(byte[] k, short kOff, byte[] rand, short randOff,
                   byte[] out6, short outOff) {
        key.setKey(k, kOff);
        for (short i = 0; i < BLOCK; i++) {
            base[i] = (byte) (rand[(short) (randOff + i)] ^ opc[i]);
        }
        encrypt(base, (short) 0, temp, (short) 0);
        computeOut(temp, (short) 0, (byte) 0x01);
        Util.arrayCopyNonAtomic(this.out, (short) 0, out6, outOff, (short) 6);
    }

    /**
     * Computes all seven functions with an already-derived OPC.
     * The output layout is identical to {@link #compute}: OPC || MAC-A || MAC-S
     * || RES || AK || CK || IK || AK(f5*).
     */
    void computeWithOpc(byte[] k, short kOff, byte[] rand, short randOff,
                        byte[] sqn, short sqnOff, byte[] amf, short amfOff,
                        byte[] output, short outputOff) {
        key.setKey(k, kOff);
        Util.arrayCopyNonAtomic(opc, (short) 0, output, (short) (outputOff + OPC_OUT), BLOCK);

        // TEMP = E[RAND xor OPC]K.
        for (short i = 0; i < BLOCK; i++) {
            base[i] = (byte) (rand[(short) (randOff + i)] ^ opc[i]);
        }
        encrypt(base, (short) 0, temp, (short) 0);

        // IN1 = SQN || AMF || SQN || AMF, then xor OPC and rotate r1=64.
        Util.arrayCopyNonAtomic(sqn, sqnOff, base, (short) 0, (short) 6);
        Util.arrayCopyNonAtomic(amf, amfOff, base, (short) 6, (short) 2);
        Util.arrayCopyNonAtomic(base, (short) 0, base, (short) 8, (short) 8);
        for (short i = 0; i < BLOCK; i++) {
            base[i] ^= opc[i];
        }
        rotateLeft(base, (short) 8);
        // OUT1 = E[TEMP xor rot(IN1 xor OPC, 64)]K xor OPC; c1 is zero.
        for (short i = 0; i < BLOCK; i++) {
            base[i] ^= temp[i];
        }
        encrypt(base, (short) 0, out, (short) 0);
        for (short i = 0; i < BLOCK; i++) {
            out[i] ^= opc[i];
        }
        Util.arrayCopyNonAtomic(out, (short) 0, output, (short) (outputOff + MAC_A_OUT), (short) 8);
        Util.arrayCopyNonAtomic(out, (short) 8, output, (short) (outputOff + MAC_S_OUT), (short) 8);

        // OUT2 carries AK(f5) in its first 6 bytes and RES in its last 8.
        computeOut(temp, (short) 0, (byte) 0x01);
        Util.arrayCopyNonAtomic(out, (short) 0, output, (short) (outputOff + AK_OUT), (short) 6);
        Util.arrayCopyNonAtomic(out, (short) 8, output, (short) (outputOff + RES_OUT), (short) 8);

        // OUT3 = CK, OUT4 = IK, and the first 6 bytes of OUT5 are AK(f5*).
        computeOut(temp, (short) 4, (byte) 0x02);
        Util.arrayCopyNonAtomic(out, (short) 0, output, (short) (outputOff + CK_OUT), BLOCK);
        computeOut(temp, (short) 8, (byte) 0x04);
        Util.arrayCopyNonAtomic(out, (short) 0, output, (short) (outputOff + IK_OUT), BLOCK);
        computeOut(temp, (short) 12, (byte) 0x08);
        Util.arrayCopyNonAtomic(out, (short) 0, output, (short) (outputOff + AK_STAR_OUT), (short) 6);
    }

    /** OUTn = E[rot(TEMP xor OPC, rBytes) xor cn]K xor OPC. */
    private void computeOut(byte[] tempValue, short rotationBytes, byte constant) {
        for (short i = 0; i < BLOCK; i++) {
            base[i] = (byte) (tempValue[i] ^ opc[i]);
        }
        rotateLeft(base, rotationBytes);
        base[15] ^= constant;
        encrypt(base, (short) 0, out, (short) 0);
        for (short i = 0; i < BLOCK; i++) {
            out[i] ^= opc[i];
        }
    }

    /** Cyclic rotation towards the most significant bit (TS 35.206 §2.2.4). */
    private void rotateLeft(byte[] value, short bytes) {
        if (bytes == 0) {
            return;
        }
        // All MILENAGE rotations are byte-aligned.  The output block is free
        // until the following encrypt call, so it doubles as the rotate scratch.
        Util.arrayCopyNonAtomic(value, (short) 0, out, (short) 0, BLOCK);
        for (short i = 0; i < BLOCK; i++) {
            short source = (short) (i + bytes);
            if (source >= BLOCK) {
                source -= BLOCK;
            }
            value[i] = out[source];
        }
    }

    private void encrypt(byte[] input, short inputOff, byte[] output, short outputOff) {
        aes.init(key, Cipher.MODE_ENCRYPT);
        aes.doFinal(input, inputOff, BLOCK, output, outputOff);
    }

    /** Clears working values on deselect (also covers the EEPROM fallback). */
    void clear() {
        zero(opc);
        zero(temp);
        zero(base);
        zero(out);
        key.clearKey();
    }

    private static void zero(byte[] value) {
        Util.arrayFillNonAtomic(value, (short) 0, (short) value.length, (byte) 0);
    }
}
