package card42.test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;

import card42.host.usim.codec.UsimCodec;
import card42.host.usim.tools.UsimPersoExporter;

/** End-to-end DGI personalization on the JVM: chunking, lifecycle and EF writes. */
final class UsimPersoStreamTest {

    private UsimPersoStreamTest() {
    }

    static void run() throws Exception {
        System.out.println("UsimPersoStream");
        Object fs = newInstance("card42.usim.UsimFileSystem");
        Object keys = newInstance("card42.usim.UsimKeys");
        Object milenage = newInstance("card42.usim.Milenage");
        Object perso = newInstance("card42.usim.UsimPerso",
                new Class<?>[] { fs.getClass(), keys.getClass(), milenage.getClass() },
                fs, keys, milenage);

        byte[] stream = UsimPersoExporter.dgiSequence(new UsimPersoExporter.Entry());
        Method feed = perso.getClass().getDeclaredMethod("feed", byte[].class, short.class, short.class);
        Method finish = perso.getClass().getDeclaredMethod("finish");
        Method isReady = perso.getClass().getDeclaredMethod("isReady");
        feed.setAccessible(true);
        finish.setAccessible(true);
        isReady.setAccessible(true);

        // Deliberately split DGI headers and values across blocks.
        for (int off = 0; off < stream.length; off += 7) {
            int len = Math.min(7, stream.length - off);
            feed.invoke(perso, stream, (short) off, (short) len);
        }
        finish.invoke(perso);
        Asserts.check((Boolean) isReady.invoke(perso), "personalization reaches READY");

        Object iccid = file(fs, (short) 0x2FE2);
        Asserts.bytes(UsimCodec.iccid("89997000000000000010"), data(iccid), "EF.ICCID personalized");
        Object imsi = file(fs, (short) 0x6F07);
        Asserts.bytes(UsimCodec.imsi("999700000000001"), data(imsi), "EF.IMSI personalized");
        Object spn = file(fs, (short) 0x6F46);
        Asserts.bytes(UsimCodec.spn("card42 USIM"), data(spn), "EF.SPN personalized");
        Object ust = file(fs, (short) 0x6F38);
        Asserts.check(UsimCodec.service(data(ust), 33), "UST mandatory bit after personalization");

        Method keyForCrypto = keys.getClass().getDeclaredMethod("keyForCrypto");
        keyForCrypto.setAccessible(true);
        byte[] k = (byte[]) keyForCrypto.invoke(keys);
        Asserts.bytes(UsimCodec.hex("465b5ce8b199b49faa5f0a2ee238a6bc"), k, "K stored for crypto");
        Object dir = file(fs, (short) 0x2F00);
        byte[] aid = UsimCodec.hex(new UsimPersoExporter.Entry().aid);
        Asserts.check(indexOf(data(dir), aid) >= 0, "EF.DIR carries the USIM AID");

        runPin1Disabled();
    }

    /** PIN1-disabled profile: IMSI/AD are readable and C6 PS_DO is clear. */
    private static void runPin1Disabled() throws Exception {
        Object fs = newInstance("card42.usim.UsimFileSystem");
        Object keys = newInstance("card42.usim.UsimKeys");
        Object milenage = newInstance("card42.usim.Milenage");
        Object perso = newInstance("card42.usim.UsimPerso",
                new Class<?>[] { fs.getClass(), keys.getClass(), milenage.getClass() },
                fs, keys, milenage);

        UsimPersoExporter.Entry e = new UsimPersoExporter.Entry();
        // Omitting @pin1/@pin2 disables both Pins; this is the srsue profile.
        e.pin1 = null;
        e.pin2 = null;
        byte[] stream = UsimPersoExporter.dgiSequence(e);
        Method feed = perso.getClass().getDeclaredMethod("feed", byte[].class, short.class, short.class);
        Method finish = perso.getClass().getDeclaredMethod("finish");
        Method isReady = perso.getClass().getDeclaredMethod("isReady");
        feed.setAccessible(true);
        finish.setAccessible(true);
        isReady.setAccessible(true);
        feed.invoke(perso, stream, (short) 0, (short) stream.length);
        finish.invoke(perso);
        Asserts.check((Boolean) isReady.invoke(perso), "PIN1-disabled profile reaches READY");

        Method adf = fs.getClass().getDeclaredMethod("selectAdf");
        adf.setAccessible(true);
        adf.invoke(fs);
        Method fcp = fs.getClass().getDeclaredMethod("writeDirFcp", byte[].class, short.class,
                byte[].class, short.class);
        fcp.setAccessible(true);
        byte[] aid = UsimCodec.hex(e.aid);
        byte[] out = new byte[128];
        short len = (Short) fcp.invoke(fs, out, (short) 0, aid, (short) aid.length);
        Asserts.check(indexOf(java.util.Arrays.copyOf(out, len),
                new byte[] { (byte) 0xC6, 0x0C, (byte) 0x90, 0x01, 0x00 }) >= 0,
                "PIN1-disabled ADF FCP clears PS_DO bit 8");

        Method access = keys.getClass().getDeclaredMethod("pin1AccessGranted");
        access.setAccessible(true);
        Asserts.check((Boolean) access.invoke(keys), "PIN1 access granted while disabled");
        Asserts.bytes(UsimCodec.imsi("999700000000001"), data(file(fs, (short) 0x6F07)),
                "PIN1-disabled EF.IMSI personalized");
    }

    private static Object newInstance(String className) throws Exception {
        Class<?> c = Class.forName(className);
        Constructor<?> ctor = c.getDeclaredConstructor();
        ctor.setAccessible(true);
        return ctor.newInstance();
    }

    private static Object newInstance(String className, Class<?>[] signature, Object... args)
            throws Exception {
        Class<?> c = Class.forName(className);
        Constructor<?> ctor = c.getDeclaredConstructor(signature);
        ctor.setAccessible(true);
        return ctor.newInstance(args);
    }

    private static Object file(Object fs, short fid) throws Exception {
        java.lang.reflect.Method m = fs.getClass().getDeclaredMethod("file", short.class);
        m.setAccessible(true);
        return m.invoke(fs, fid);
    }

    private static byte[] data(Object file) throws Exception {
        java.lang.reflect.Field f = file.getClass().getDeclaredField("data");
        f.setAccessible(true);
        return (byte[]) f.get(file);
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer: for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
