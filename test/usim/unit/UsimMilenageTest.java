package card42.test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;

import card42.host.common.util.Hex;
import card42.host.usim.crypto.Milenage;

/** Host and card Milenage against every TS 35.208 conformance vector. */
final class UsimMilenageTest {

    private UsimMilenageTest() {
    }

    static void run() throws Exception {
        System.out.println("UsimMilenage");
        String[][] vectors = vectors();
        Object card = newCardMilenage();
        Method compute = card.getClass().getDeclaredMethod("compute",
                byte[].class, short.class, byte[].class, short.class);
        compute.setAccessible(true);
        for (int i = 0; i < vectors.length; i++) {
            String[] v = vectors[i];
            byte[] k = Hex.parse(v[0]);
            byte[] op = Hex.parse(v[4]);
            byte[] rand = Hex.parse(v[1]);
            byte[] sqn = Hex.parse(v[2]);
            byte[] amf = Hex.parse(v[3]);
            byte[] opc = Hex.parse(v[5]);
            byte[] expected = expected(v);

            Asserts.bytes(opc, Milenage.opc(k, op), "host OPc set " + (i + 1));
            byte[] host = Milenage.compute(k, opc, rand, sqn, amf);
            Asserts.bytes(expected, host, "host Milenage set " + (i + 1));

            byte[] input = concat(k, op, rand, sqn, amf);
            byte[] out = new byte[84];
            compute.invoke(card, input, (short) 0, out, (short) 0);
            Asserts.bytes(expected, out, "card Milenage set " + (i + 1));
        }
    }

    private static Object newCardMilenage() throws Exception {
        Class<?> c = Class.forName("card42.usim.Milenage");
        Constructor<?> ctor = c.getDeclaredConstructor();
        ctor.setAccessible(true);
        return ctor.newInstance();
    }

    private static String[][] vectors() {
        return UsimVectors.SETS;
    }

    private static byte[] expected(String[] v) {
        return concat(Hex.parse(v[5]), Hex.parse(v[6]), Hex.parse(v[7]), Hex.parse(v[8]),
                Hex.parse(v[9]), Hex.parse(v[10]), Hex.parse(v[11]), Hex.parse(v[12]));
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }
}
