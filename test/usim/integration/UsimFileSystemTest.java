package card42.test;

import java.util.Arrays;

import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

import card42.host.common.cli.Args;
import card42.host.common.util.Hex;
import card42.host.usim.codec.UsimCodec;
import card42.host.usim.transport.UsimTerminal;

/** Phase-1 USIM file system, SFI/record access and PIN/ADM access control. */
public final class UsimFileSystemTest {

    private UsimFileSystemTest() {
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
            run(new UsimTerminal(card.getBasicChannel()));
        } finally {
            card.disconnect(true);
        }
        if (Checks.failures() > 0) {
            System.out.println("FAILED: " + Checks.failures() + " USIM phase-1 check(s)");
            System.exit(1);
        }
        System.out.println("ALL USIM PHASE-1 CHECKS PASSED");
    }

    private static void run(UsimTerminal usim) {
        ResponseAPDU mf = usim.selectMf();
        Checks.check("reset default MF", mf.getSW(), 0x9000);
        Checks.check("MF FCP starts with 62", mf.getData().length > 2 && mf.getData()[0] == 0x62);

        usim.select((short) 0x2F00);
        ResponseAPDU dir = usim.readRecord(1, 0x04);
        Checks.check("MF EF.DIR record 1 readable without SELECT", dir.getSW(), 0x9000);
        byte[] aid = Hex.parse(UsimTerminal.USIM_AID);
        Checks.check("EF.DIR advertises the USIM AID", indexOf(dir.getData(), aid) >= 0);

        ResponseAPDU iccid = usim.readBinary((short) 0x2FE2);
        Checks.check("EF.ICCID read", iccid.getSW(), 0x9000);
        Checks.bytes(UsimCodec.iccid("89997000000000000010"), iccid.getData(), "EF.ICCID contents");
        ResponseAPDU pl = usim.readBinary((short) 0x2F05);
        Checks.bytes(new byte[] { 'e', 'n' }, pl.getData(), "EF.PL preferred language");

        // Writing ICCID is forbidden by its ACL (NEVER), even after ADM.
        usim.select((short) 0x2FE2);
        ResponseAPDU ro = usim.updateBinary(0, new byte[10]);
        Checks.check("EF.ICCID update refused (NEVER)", ro.getSW(), 0x6982);

        ResponseAPDU adf = usim.selectUsim();
        Checks.check("SELECT USIM ADF", adf.getSW(), 0x9000);
        Checks.check("ADF FCP carries the AID", indexOf(adf.getData(), aid) >= 0);

        // From ADF, an MF-level EF must be reachable via the parent DF
        // (TS 102 221 §11.1.1.2); modems use this after selecting the USIM.
        ResponseAPDU iccidFromAdf = usim.readBinary((short) 0x2FE2);
        Checks.check("EF.ICCID selectable from ADF", iccidFromAdf.getSW(), 0x9000);
        Checks.bytes(UsimCodec.iccid("89997000000000000010"), iccidFromAdf.getData(),
                "EF.ICCID contents from ADF");
        // Selecting the MF-level EF moved the current directory to the MF.
        ResponseAPDU backToAdf = usim.selectUsim();
        Checks.check("re-select ADF after MF file", backToAdf.getSW(), 0x9000);

        // EF.SPN is ALWAYS-readable, IMSI requires PIN1 (TS 31.102 §4.2.2).
        ResponseAPDU spn = usim.readBinary((short) 0x6F46);
        Checks.bytes(UsimCodec.spn("card42 USIM"), spn.getData(), "EF.SPN before PIN");
        ResponseAPDU imsiBlocked = usim.readBinary((short) 0x6F07);
        Checks.check("EF.IMSI before PIN1 -> 6982", imsiBlocked.getSW(), 0x6982);

        ResponseAPDU wrong = usim.verify(1, "00000000");
        Checks.check("wrong PIN1 -> 63C2", wrong.getSW(), 0x63C2);
        ResponseAPDU ok = usim.verify(1, "12345678");
        Checks.check("PIN1 verified", ok.getSW(), 0x9000);

        ResponseAPDU imsi = usim.readBinary((short) 0x6F07);
        Checks.bytes(UsimCodec.imsi("999700000000001"), imsi.getData(), "EF.IMSI contents");
        ResponseAPDU sfi = usim.readBinarySfi(7, 0, 9);
        Checks.bytes(imsi.getData(), sfi.getData(), "SFI(7) resolves to EF.IMSI");

        ResponseAPDU ust = usim.readBinary((short) 0x6F38);
        Checks.check("UST service 33 set", UsimCodec.service(ust.getData(), 33));
        Checks.check("UST SPN(19) set", UsimCodec.service(ust.getData(), 19));
        Checks.check("UST EPS(85) set", UsimCodec.service(ust.getData(), 85));
        Checks.check("UST GSM access(27) clear", !UsimCodec.service(ust.getData(), 27));
        ResponseAPDU ad = usim.readBinary((short) 0x6FAD);
        Checks.check("EF.AD MNC length = 2", UsimCodec.mncLength(ad.getData()) == 2);

        // ADM-gated transparent EF update, then read-back.
        ResponseAPDU adm = usim.verify(0x82, "12345678");
        Checks.check("ADM verified", adm.getSW(), 0x9000);
        byte[] newSpn = UsimCodec.spn("test42");
        usim.select((short) 0x6F46);
        ResponseAPDU upd = usim.updateBinary(0, newSpn);
        Checks.check("UPDATE EF.SPN with ADM", upd.getSW(), 0x9000);
        ResponseAPDU spn2 = usim.readBinary((short) 0x6F46);
        Checks.bytes(newSpn, spn2.getData(), "EF.SPN after update");

        // Linear-fixed EF: record read/update and record modes.
        usim.select((short) 0x6FE4);
        ResponseAPDU eps = usim.readRecord(1, 0x04);
        Checks.check("EF.EPSNSC record 1 length", eps.getData().length, 54);
        byte[] pattern = new byte[54];
        for (int i = 0; i < pattern.length; i++) {
            pattern[i] = (byte) (i + 1);
        }
        ResponseAPDU ur = usim.updateRecord(1, 0x04, pattern);
        Checks.check("UPDATE EF.EPSNSC record 1", ur.getSW(), 0x9000);
        ResponseAPDU rr = usim.readRecord(1, 0x04);
        Checks.bytes(pattern, rr.getData(), "EF.EPSNSC record 1 after update");
        ResponseAPDU next = usim.readRecord(0, 0x02);
        Checks.check("READ RECORD NEXT -> record 2", next.getSW(), 0x9000);
        ResponseAPDU prev = usim.readRecord(0, 0x03);
        Checks.bytes(pattern, prev.getData(), "READ RECORD PREVIOUS -> record 1");
        ResponseAPDU missing = usim.readRecord(3, 0x04);
        Checks.check("record 3 outside EF -> 6A83", missing.getSW(), 0x6A83);

        ResponseAPDU status = usim.status();
        Checks.check("STATUS", status.getSW(), 0x9000);
        Checks.check("STATUS returns FCP 62", status.getData().length > 2 && status.getData()[0] == 0x62);
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer: for (int i = 0; i + needle.length <= haystack.length; i++) {
            if (Arrays.equals(needle, Arrays.copyOfRange(haystack, i, i + needle.length))) {
                return i;
            }
        }
        return -1;
    }
}
