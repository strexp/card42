package card42.host.usim.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Host-side MILENAGE reference (3GPP TS 35.206 §4) used by the AuC and tests. */
public final class Milenage {

    private Milenage() {
    }

    public static byte[] opc(byte[] k, byte[] op) {
        return xor(op, aes(k, op));
    }

    /** f5: the 6-byte anonymity key for one RAND. */
    public static byte[] f5(byte[] k, byte[] opc, byte[] rand) {
        byte[] temp = aes(k, xor(rand, opc));
        return Arrays.copyOf(out2(k, opc, temp), 6);
    }

    /** Full AKA: OPc || MAC-A || MAC-S || RES || AK || CK || IK || AK(f5*). */
    public static byte[] compute(byte[] k, byte[] opc, byte[] rand, byte[] sqn, byte[] amf) {
        byte[] temp = aes(k, xor(rand, opc));
        byte[] in1 = new byte[16];
        System.arraycopy(sqn, 0, in1, 0, 6);
        System.arraycopy(amf, 0, in1, 6, 2);
        System.arraycopy(in1, 0, in1, 8, 8);
        byte[] out1 = out(k, opc, xor(temp, rot(xor(in1, opc), 8)), (byte) 0x00);
        byte[] out2 = out2(k, opc, temp);
        byte[] out3 = out(k, opc, rot(xor(temp, opc), 4), (byte) 0x02);
        byte[] out4 = out(k, opc, rot(xor(temp, opc), 8), (byte) 0x04);
        byte[] out5 = out(k, opc, rot(xor(temp, opc), 12), (byte) 0x08);
        byte[] result = new byte[84];
        System.arraycopy(opc, 0, result, 0, 16);
        System.arraycopy(out1, 0, result, 16, 16);       // MAC-A || MAC-S
        System.arraycopy(out2, 8, result, 32, 8);        // RES
        System.arraycopy(out2, 0, result, 40, 6);        // AK (f5)
        System.arraycopy(out3, 0, result, 46, 16);       // CK
        System.arraycopy(out4, 0, result, 62, 16);       // IK
        System.arraycopy(out5, 0, result, 78, 6);        // AK (f5*)
        return result;
    }

    private static byte[] out2(byte[] k, byte[] opc, byte[] temp) {
        return out(k, opc, xor(temp, opc), (byte) 0x01);
    }

    private static byte[] out(byte[] k, byte[] opc, byte[] value, byte constant) {
        value[15] ^= constant;
        return xor(aes(k, value), opc);
    }

    /** rot(x, rBytes) towards the most significant bit (TS 35.206 §2.2.4). */
    private static byte[] rot(byte[] x, int bytes) {
        byte[] out = new byte[16];
        for (int i = 0; i < 16; i++) {
            out[i] = x[(i + bytes) & 15];
        }
        return out;
    }

    private static byte[] aes(byte[] k, byte[] block) {
        try {
            Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"));
            return cipher.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = (byte) (a[i] ^ b[i]);
        }
        return out;
    }
}
