package card42.test;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

import card42.host.common.cli.Args;
import card42.host.common.util.Hex;
import card42.host.usim.codec.UsimCodec;
import card42.host.usim.crypto.Milenage;
import card42.host.usim.crypto.UsimAuc;

/**
 * Phase-3 srsue interop gate: PIN1-disabled profile.
 *
 * <p>srsue 25.10 is compiled with {@code CHECK_SIM_PIN 0}; it reads EF.IMSI and
 * EF.AD before any VERIFY and expects case-3 responses ({@code 61xx} + GET
 * RESPONSE) and {@code 6Cxx} record-length discovery.  This suite runs against
 * {@code perso/usim/sample-no-pin.perso}.
 */
public final class UsimPinDisabledTest {

    private static final byte[] USIM_AID = Hex.parse("A0000000871002FFFFFFFF89FFFFFF");
    private static final byte[] K = Hex.parse("465b5ce8b199b49faa5f0a2ee238a6bc");
    private static final byte[] OP = Hex.parse("cdc202d5123e20f62b6d676ac72cb318");
    private static final byte[] SQN = Hex.parse("000000000001");
    private static final byte[] RAND = Hex.parse("23553cbe9637a89d218ae64dae47bf35");

    private UsimPinDisabledTest() {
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
            run(card.getBasicChannel());
        } finally {
            card.disconnect(true);
        }
        if (Checks.failures() > 0) {
            System.out.println("FAILED: " + Checks.failures() + " USIM PIN1-disabled check(s)");
            System.exit(1);
        }
        System.out.println("ALL USIM PIN1-DISABLED CHECKS PASSED");
    }

    private static void run(CardChannel channel) throws Exception {
        // srsue _select_file() sends SELECT-by-AID with P2=04 and no Le.
        // The jcsl socket provider performs the GET RESPONSE itself, so the
        // final ResponseAPDU is 9000 + FCP; a raw PC/SC client sees 61xx first.
        ResponseAPDU select = channel.transmit(new CommandAPDU(0x00, 0xA4, 0x04, 0x04, USIM_AID));
        Checks.check("case-3 SELECT ADF", select.getSW(), 0x9000);
        Checks.check("case-3 SELECT ADF returns FCP",
                select.getData().length > 0 && select.getData()[0] == 0x62 ? 0 : 1, 0);
        Checks.check("C6 PS_DO has PIN1 disabled",
                indexOf(select.getData(), new byte[] { (byte) 0xC6, 0x0C, (byte) 0x90, 0x01, 0x00 }) >= 0
                        ? 0 : 1, 0);

        // EF.IMSI must be readable without VERIFY PIN1.
        ResponseAPDU imsi = readBinary(channel, 0x6F07, 9);
        Checks.check("EF.IMSI without PIN1 -> 9000", imsi.getSW(), 0x9000);
        Checks.bytes(UsimCodec.imsi("999700000000001"), imsi.getData(), "EF.IMSI contents");

        // EF.AD is ALW-readable (TS 31.102 §4.2.18).
        ResponseAPDU ad = readBinary(channel, 0x6FAD, 16);
        Checks.check("EF.AD without PIN1 -> 9000", ad.getSW(), 0x9000);
        Checks.check("EF.AD MNC length", UsimCodec.mncLength(ad.getData()), 2);

        // EF.UST remains PIN-readable, but PIN1 is disabled in this profile.
        ResponseAPDU ust = readBinary(channel, 0x6F38, 16);
        Checks.check("EF.UST without PIN1 -> 9000", ust.getSW(), 0x9000);
        Checks.check("UST service 33", UsimCodec.service(ust.getData(), 33) ? 1 : 0, 1);

        // srsue get_record_len(): Le=255 must return 6C <record length>.
        ResponseAPDU dir = select(channel, 0x2F00);
        Checks.check("SELECT EF.DIR", dir.getSW(), 0x9000);
        // A raw PC/SC client sees 6C20 and retries with Le=32; jcsl's socket
        // provider performs that retry itself.
        ResponseAPDU record = channel.transmit(new CommandAPDU(0x00, 0xB2, 0x01, 0x04, 0xFF));
        Checks.check("READ RECORD Le=255 resolved", record.getSW(), 0x9000);
        Checks.check("EF.DIR record length", record.getData().length, 32);

        // AUTHENTICATE requires the USIM ADF as current directory.
        ResponseAPDU adf = select(channel, 0x7FFF);
        Checks.check("re-select ADF before AUTHENTICATE", adf.getSW(), 0x9000);

        // AUTHENTICATE without VERIFY PIN1 (PIN1 disabled): case-3, then GET RESPONSE.
        byte[] rand = RAND.clone();
        byte[] opc = Milenage.opc(K, OP);
        UsimAuc.Vector vector = new UsimAuc(K, opc).at(SQN, rand);
        byte[] authData = new byte[1 + 16 + 1 + 16];
        authData[0] = 0x10;
        System.arraycopy(vector.rand, 0, authData, 1, 16);
        authData[17] = 0x10;
        System.arraycopy(vector.autn, 0, authData, 18, 16);
        ResponseAPDU authResp = channel.transmit(new CommandAPDU(0x00, 0x88, 0x00, 0x81, authData));
        Checks.check("AUTHENTICATE case-3", authResp.getSW(), 0x9000);
        byte[] expected = new byte[1 + 1 + vector.xres.length + 1 + vector.ck.length
                + 1 + vector.ik.length];
        int p = 0;
        expected[p++] = (byte) 0xDB;
        expected[p++] = (byte) vector.xres.length;
        System.arraycopy(vector.xres, 0, expected, p, vector.xres.length);
        p += vector.xres.length;
        expected[p++] = (byte) vector.ck.length;
        System.arraycopy(vector.ck, 0, expected, p, vector.ck.length);
        p += vector.ck.length;
        expected[p++] = (byte) vector.ik.length;
        System.arraycopy(vector.ik, 0, expected, p, vector.ik.length);
        Checks.bytes(expected, authResp.getData(), "AUTHENTICATE RES/CK/IK");
    }

    private static ResponseAPDU select(CardChannel channel, int fid) throws Exception {
        return channel.transmit(new CommandAPDU(0x00, 0xA4, 0x00, 0x04,
                new byte[] { (byte) (fid >>> 8), (byte) fid }, 256));
    }

    private static ResponseAPDU readBinary(CardChannel channel, int fid, int length) throws Exception {
        select(channel, fid);
        return channel.transmit(new CommandAPDU(0x00, 0xB0, 0x00, 0x00, length));
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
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
