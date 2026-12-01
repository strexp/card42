package card42.test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;

import card42.host.common.util.Hex;

/** SQNMS freshness window (TS 33.102 Annex C.2.1 / C.2.2). */
final class UsimSqnTest {

    private UsimSqnTest() {
    }

    static void run() throws Exception {
        System.out.println("UsimSqn");
        Class<?> c = Class.forName("card42.usim.UsimKeys");
        Constructor<?> ctor = c.getDeclaredConstructor();
        ctor.setAccessible(true);
        Object keys = ctor.newInstance();
        Method setSqn = c.getDeclaredMethod("setSqn", byte[].class, short.class);
        Method accept = c.getDeclaredMethod("acceptSqn", byte[].class);
        setSqn.setAccessible(true);
        accept.setAccessible(true);

        setSqn.invoke(keys, new byte[6], (short) 0);
        Asserts.check((Boolean) accept.invoke(keys, sqn(1)), "first SQN accepted");
        Asserts.check(!(Boolean) accept.invoke(keys, sqn(1)), "same SQN rejected as replay");
        Asserts.check((Boolean) accept.invoke(keys, sqn(2)), "next SQN accepted");
        Asserts.check(!(Boolean) accept.invoke(keys, sqn(1)), "older SQN rejected");
        Asserts.check((Boolean) accept.invoke(keys, sqn(0x20)), "IND=0 accepted");
        Asserts.check((Boolean) accept.invoke(keys, sqn(0x21)), "IND=1 accepted");
        Asserts.check(!(Boolean) accept.invoke(keys, sqn(0x20)), "same IND replay rejected");
        Asserts.check(!(Boolean) accept.invoke(keys, sqn(0x10000022L)), "jump beyond delta rejected");
        Asserts.check((Boolean) accept.invoke(keys, sqn(0x22)), "small forward jump accepted");
    }

    private static byte[] sqn(long value) {
        byte[] out = new byte[6];
        for (int i = 5; i >= 0; i--) {
            out[i] = (byte) (value & 0xFF);
            value >>>= 8;
        }
        return out;
    }
}
