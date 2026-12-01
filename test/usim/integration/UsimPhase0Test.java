package card42.test;

import java.util.Arrays;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

import card42.host.common.cli.Args;
import card42.host.common.transport.Terminal;
import card42.host.common.util.Hex;

/** Phase-0 J3R180/jcsl feasibility gate for the dependency-free USIM skeleton. */
public final class UsimPhase0Test {

    private static final byte[] USIM_AID = Hex.parse("A0000000871002FFFFFFFF89FFFFFF");
    private static final byte[] USIM_AID_PREFIX = Hex.parse("A0000000871002");
    private static final byte[] ICCID = Hex.parse("98990700000000000001");

    private UsimPhase0Test() {
    }

    public static void main(String[] argv) throws Exception {
        Args args = new Args(argv, new String[] { "host" }, new String[0]);
        String host = args.get("host", "socket:localhost:9025");
        CardTerminal terminal = TestTerminals.getTerminal(host.split(":"));
        if (terminal == null || !terminal.waitForCardPresent(10000)) {
            throw new IllegalStateException("Connection to card failed on " + host);
        }
        Card card = terminal.connect("*");
        try {
            run(card.getBasicChannel(), host.startsWith("socket:"));
        } finally {
            card.disconnect(true);
        }
        if (Checks.failures() > 0) {
            System.out.println("FAILED: " + Checks.failures() + " USIM phase-0 check(s)");
            System.exit(1);
        }
        System.out.println("ALL USIM PHASE-0 CHECKS PASSED");
    }

    private static void run(CardChannel channel, boolean simulator) throws Exception {
        // Immediately after reset: no ISD and no USIM AID selection first.
        ResponseAPDU mf = channel.transmit(new CommandAPDU(0x00, 0xA4, 0x00, 0x04,
                Hex.parse("3F00"), 256));
        Checks.check("reset default selection serves MF", mf.getSW(), 0x9000);
        checkFcp("MF FCP", mf.getData(), 0x3F00, true);

        ResponseAPDU iccidSelect = channel.transmit(new CommandAPDU(0x00, 0xA4, 0x08, 0x04,
                Hex.parse("3F002FE2"), 256));
        Checks.check("MF path selects EF.ICCID", iccidSelect.getSW(), 0x9000);
        checkFcp("EF.ICCID FCP", iccidSelect.getData(), 0x2FE2, false);

        ResponseAPDU iccid = channel.transmit(new CommandAPDU(0x00, 0xB0, 0x00, 0x00, 10));
        Checks.check("READ EF.ICCID", iccid.getSW(), 0x9000);
        Checks.bytes(ICCID, iccid.getData(), "EF.ICCID contents");
        ResponseAPDU tail = channel.transmit(new CommandAPDU(0x00, 0xB0, 0x00, 0x06, 4));
        Checks.bytes(Arrays.copyOfRange(ICCID, 6, 10), tail.getData(), "EF.ICCID offset read");
        ResponseAPDU outside = channel.transmit(new CommandAPDU(0x00, 0xB0, 0x00, 0x0A, 1));
        Checks.check("EF.ICCID offset outside file", outside.getSW(), 0x6B00);
        ResponseAPDU unknown = channel.transmit(new CommandAPDU(0x00, 0xA4, 0x00, 0x0C,
                Hex.parse("2FFF"), 0));
        Checks.check("unknown FID is rejected", unknown.getSW(), 0x6A82);

        ResponseAPDU selected = channel.transmit(select(USIM_AID, 256));
        Checks.check("SELECT full USIM AID", selected.getSW(), 0x9000);
        checkAdfFcp("USIM ADF FCP", selected.getData());
        ResponseAPDU partial = channel.transmit(select(USIM_AID_PREFIX, 256));
        Checks.check("SELECT right-truncated USIM AID", partial.getSW(), 0x9000);
        checkAdfFcp("truncated-AID ADF FCP", partial.getData());

        // A deliberately short first Le exercises the applet's pending-response
        // state and the same CLA=00 GET RESPONSE used by a T=0 terminal.
        ResponseAPDU first = channel.transmit(select(USIM_AID, 4));
        // Depending on the transport, the JDK/PCSC layer or the suite itself
        // performs the GET RESPONSE: both shapes are valid, so accept a merged
        // full FCP or the explicit two-APDU '61 xx' + GET RESPONSE sequence.
        if (first.getSW() == 0x9000) {
            Checks.check("transport merged the short-Le response", first.getData().length > 4);
            checkAdfFcp("merged ADF FCP", first.getData());
            ResponseAPDU none = channel.transmit(new CommandAPDU(0x00, 0xC0, 0, 0, 0));
            Checks.check("no response bytes remain pending", none.getSW(), 0x6A88);
        } else {
            Checks.check("short Le leaves response bytes", first.getSW1(), 0x61);
            Checks.check("short Le returns four FCP bytes", first.getData().length, 4);
            ResponseAPDU rest = channel.transmit(new CommandAPDU(0x00, 0xC0, 0x00, 0x00,
                    first.getSW2()));
            Checks.check("GET RESPONSE", rest.getSW(), 0x9000);
            byte[] reassembled = new byte[first.getData().length + rest.getData().length];
            System.arraycopy(first.getData(), 0, reassembled, 0, first.getData().length);
            System.arraycopy(rest.getData(), 0, reassembled, first.getData().length,
                    rest.getData().length);
            checkAdfFcp("reassembled ADF FCP", reassembled);
        }

        // Phase-0 diagnostics are ADM-gated: a phone without the ADM cannot use
        // them, while the test suite proves the operator path still works.
        ResponseAPDU adm = channel.transmit(new CommandAPDU(0x00, 0x20, 0x00, 0x82,
                Hex.parse("3132333435363738"), 0));
        Checks.check("ADM verified for phase-0 diagnostics", adm.getSW(), 0x9000);

        long totalNanos = 0;
        for (int i = 0; i < VECTORS.length; i++) {
            String[] v = VECTORS[i];
            byte[] input = concat(v[0], v[4], v[1], v[2], v[3]);
            byte[] expected = concat(v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12]);
            long start = System.nanoTime();
            ResponseAPDU r = channel.transmit(new CommandAPDU(0x80, 0xF0, 0, 0, input, 256));
            totalNanos += System.nanoTime() - start;
            Checks.check("MILENAGE set " + (i + 1) + " SW", r.getSW(), 0x9000);
            Checks.bytes(expected, r.getData(), "MILENAGE TS 35.208 set " + (i + 1));
        }
        System.out.printf("MILENAGE vectors=%d, mean APDU+on-card time=%.3f ms%n",
                VECTORS.length, totalNanos / 1.0e6 / VECTORS.length);

        // The phase-0 platform probe rejects only a short non-zero Le with
        // 6C09; the host transport must retry with Le=09.  On the real card the
        // no-Le (case-1) form is exercised too, which previously exposed the
        // host's P2-overwrite retry bug.
        Terminal terminal = new Terminal(channel);
        ResponseAPDU platform = simulator
                ? channel.transmit(new CommandAPDU(0x80, 0xF1, 0, 0, 9))
                : terminal.transmit(new CommandAPDU(0x80, 0xF1, 0, 0, 5));
        if (!simulator) {
            ResponseAPDU noLe = terminal.transmit(new CommandAPDU(0x80, 0xF1, 0, 0, 0));
            Checks.check("platform report without Le (case 1)", noLe.getSW(), 0x9000);
            Checks.check("case-1 report length", noLe.getData().length, 9);
        }
        Checks.check(simulator ? "platform report" : "6C09 retry and platform report",
                platform.getSW(), 0x9000);
        Checks.check("platform report length", platform.getData().length, 9);
        if (platform.getData().length == 9) {
            byte[] p = platform.getData();
            System.out.printf("platform protocol=0x%02X, persistent(raw)=0x%04X, "
                    + "transientReset=%d, transientDeselect=%d, maxCommit=%d%n",
                    p[0], ((p[1] & 0xFF) << 8) | (p[2] & 0xFF),
                    (p[3] << 8) | (p[4] & 0xFF), (p[5] << 8) | (p[6] & 0xFF),
                    (p[7] << 8) | (p[8] & 0xFF));
        }
    }

    private static CommandAPDU select(byte[] aid, int le) {
        return new CommandAPDU(0x00, 0xA4, 0x04, 0x04, aid, le);
    }

    private static void checkAdfFcp(String name, byte[] fcp) {
        checkFcp(name, fcp, 0x7FFF, false);
        Checks.check(name + " carries instance AID", containsTlv(fcp, 0x84, USIM_AID));
        Checks.check(name + " carries PIN status", findTlv(fcp, 0xC6) >= 0);
    }

    private static void checkFcp(String name, byte[] fcp, int fid, boolean mf) {
        boolean framed = fcp.length >= 2 && (fcp[0] & 0xFF) == 0x62
                && (fcp[1] & 0xFF) == fcp.length - 2;
        Checks.check(name + " is FCP 62", framed);
        Checks.check(name + " FID", containsTlv(fcp, 0x83,
                new byte[] { (byte) (fid >>> 8), (byte) fid }));
        Checks.check(name + " operational", containsTlv(fcp, 0x8A, new byte[] { 0x05 }));
        Checks.check(name + " security attributes", findTlv(fcp, 0x8B) >= 0);
        if (mf) {
            Checks.check(name + " MF proprietary data", findTlv(fcp, 0xA5) >= 0);
        }
        if (fid == 0x2FE2) {
            Checks.check(name + " ten-byte file size", containsTlv(fcp, 0x80,
                    new byte[] { 0, 10 }));
            Checks.check(name + " no SFI", containsTlv(fcp, 0x88, new byte[0]));
        }
    }

    private static int findTlv(byte[] fcp, int tag) {
        if (fcp.length < 2 || (fcp[0] & 0xFF) != 0x62) {
            return -1;
        }
        int p = 2;
        while (p + 2 <= fcp.length) {
            int t = fcp[p] & 0xFF;
            int n = fcp[p + 1] & 0xFF;
            if (t == tag) {
                return p;
            }
            p += 2 + n;
        }
        return -1;
    }

    private static boolean containsTlv(byte[] fcp, int tag, byte[] value) {
        int p = findTlv(fcp, tag);
        return p >= 0 && (fcp[p + 1] & 0xFF) == value.length
                && Arrays.equals(value, Arrays.copyOfRange(fcp, p + 2, p + 2 + value.length));
    }

    private static byte[] concat(String... hex) {
        int length = 0;
        for (String h : hex) {
            length += h.length() / 2;
        }
        byte[] out = new byte[length];
        int p = 0;
        for (String h : hex) {
            byte[] b = Hex.parse(h);
            System.arraycopy(b, 0, out, p, b.length);
            p += b.length;
        }
        return out;
    }

    private static final String[][] VECTORS = UsimVectors.SETS;
}
