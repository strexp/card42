package card42.host.usim.crypto;

import java.security.SecureRandom;
import java.util.Arrays;

/** Authentication-vector generator used as the test network's AuC/HSS side. */
public final class UsimAuc {

    /** One (RAND, AUTN, XRES, CK, IK, SQN) quintet. */
    public static final class Vector {
        public final byte[] rand;
        public final byte[] autn;
        public final byte[] xres;
        public final byte[] ck;
        public final byte[] ik;
        public final byte[] sqn;

        Vector(byte[] rand, byte[] autn, byte[] xres, byte[] ck, byte[] ik, byte[] sqn) {
            this.rand = rand;
            this.autn = autn;
            this.xres = xres;
            this.ck = ck;
            this.ik = ik;
            this.sqn = sqn;
        }
    }

    private final byte[] k;
    private final byte[] opc;
    private final byte[] amf;
    private final byte[] counter = new byte[6];
    private final SecureRandom random = new SecureRandom();

    public UsimAuc(byte[] k, byte[] opc) {
        this(k, opc, new byte[] { (byte) 0x80, 0x00 });
    }

    public UsimAuc(byte[] k, byte[] opc, byte[] amf) {
        this.k = k.clone();
        this.opc = opc.clone();
        this.amf = amf.clone();
    }

    /** Issues the next vector with a random RAND and an incremented SQN. */
    public Vector next() {
        increment(counter);
        byte[] rand = new byte[16];
        random.nextBytes(rand);
        return at(counter, rand);
    }

    /** Issues a vector for an explicit SQN/RAND (used for resync and MAC tests). */
    public Vector at(byte[] sqn, byte[] rand) {
        byte[] autn = new byte[16];
        byte[] ak = Milenage.f5(k, opc, rand);
        for (int i = 0; i < 6; i++) {
            autn[i] = (byte) (sqn[i] ^ ak[i]);
        }
        autn[6] = amf[0];
        autn[7] = amf[1];
        byte[] full = Milenage.compute(k, opc, rand, sqn, amf);
        System.arraycopy(full, 16, autn, 8, 8); // MAC-A
        return new Vector(rand, autn,
                Arrays.copyOfRange(full, 32, 40),
                Arrays.copyOfRange(full, 46, 62),
                Arrays.copyOfRange(full, 62, 78), sqn.clone());
    }

    /** Expected AUTS for a resynchronisation: Conc(SQNMS) || MAC-S. */
    public byte[] auts(byte[] rand, byte[] sqnMs) {
        byte[] full = Milenage.compute(k, opc, rand, sqnMs, new byte[2]);
        byte[] auts = new byte[14];
        for (int i = 0; i < 6; i++) {
            auts[i] = (byte) (sqnMs[i] ^ full[78 + i]);
        }
        System.arraycopy(full, 24, auts, 6, 8);
        return auts;
    }

    public byte[] key() {
        return k.clone();
    }

    public byte[] opc() {
        return opc.clone();
    }

    private static void increment(byte[] value) {
        for (int i = value.length - 1; i >= 0; i--) {
            value[i]++;
            if (value[i] != 0) {
                return;
            }
        }
    }
}
