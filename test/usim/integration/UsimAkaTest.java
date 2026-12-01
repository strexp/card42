package card42.test;

import java.util.Arrays;

import javax.smartcardio.Card;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.ResponseAPDU;

import card42.host.common.cli.Args;
import card42.host.common.util.Hex;
import card42.host.usim.codec.UsimCodec;
import card42.host.usim.crypto.Milenage;
import card42.host.usim.crypto.UsimAuc;
import card42.host.usim.transport.UsimTerminal;

/** Phase-2 AKA: success, EF.Keys update, MAC error and AUTS resynchronisation. */
public final class UsimAkaTest {

    private UsimAkaTest() {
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
            System.out.println("FAILED: " + Checks.failures() + " USIM AKA check(s)");
            System.exit(1);
        }
        System.out.println("ALL USIM AKA CHECKS PASSED");
    }

    private static void run(UsimTerminal usim) throws Exception {
        byte[] k = Hex.parse("465b5ce8b199b49faa5f0a2ee238a6bc");
        byte[] op = Hex.parse("cdc202d5123e20f62b6d676ac72cb318");
        byte[] opc = Milenage.opc(k, op);
        Checks.bytes(Hex.parse("cd63cb71954a9f4e48a5994e37a02baf"), opc, "host OPc matches TS 35.208 set 1");
        UsimAuc auc = new UsimAuc(k, opc);

        usim.selectUsim();
        UsimTerminal.AkaResult noPin = usim.authenticate(auc.next());
        Checks.check("AUTHENTICATE before PIN1 -> 6982", noPin.sw, 0x6982);
        ResponseAPDU pin = usim.verify(1, "12345678");
        Checks.check("PIN1 verified", pin.getSW(), 0x9000);

        // --- Success --------------------------------------------------------
        UsimAuc.Vector good = auc.next();
        UsimTerminal.AkaResult ok = usim.authenticate(good);
        Checks.check("AUTHENTICATE success", ok.success());
        if (ok.success()) {
            Checks.bytes(good.xres, ok.res, "RES matches AuC");
            Checks.bytes(good.ck, ok.ck, "CK matches AuC");
            Checks.bytes(good.ik, ok.ik, "IK matches AuC");
        }

        // EF.Keys now carries KSI || CK || IK (TS 31.102 §4.2.3).
        ResponseAPDU keysEf = usim.readBinary((short) 0x6F08);
        Checks.check("EF.Keys readable after authentication", keysEf.getSW(), 0x9000);
        if (ok.success() && keysEf.getData().length == 33) {
            Checks.check("EF.Keys KSI is in 1..7", keysEf.getData()[0] >= 1 && keysEf.getData()[0] <= 7);
            Checks.bytes(ok.ck, Arrays.copyOfRange(keysEf.getData(), 1, 17), "EF.Keys CK");
            Checks.bytes(ok.ik, Arrays.copyOfRange(keysEf.getData(), 17, 33), "EF.Keys IK");
        }

        // --- MAC failure ----------------------------------------------------
        UsimAuc.Vector bad = auc.next();
        bad.autn[8] ^= 0x01; // corrupt MAC-A, leave SQN/AMF untouched
        UsimTerminal.AkaResult mac = usim.authenticate(bad);
        Checks.check("bad MAC -> 9862", mac.sw, 0x9862);

        // --- Synchronisation failure ---------------------------------------
        // The accepted counter is `good.sqn`; a vector with an all-zero SQN is
        // older than the IND slot that was just written, so the card must answer
        // DC || AUTS rather than another RES.
        byte[] older = new byte[6];
        UsimAuc.Vector stale = auc.at(older, good.rand);
        UsimTerminal.AkaResult sync = usim.authenticate(stale);
        Checks.check("stale SQN -> AUTS", sync.synchronisationFailure());
        if (sync.synchronisationFailure()) {
            byte[] expected = auc.auts(stale.rand, good.sqn);
            Checks.bytes(expected, sync.auts, "AUTS Conc(SQNMS)||MAC-S");
        }

        // Unsupported context selector (GSM context is out of scope here).
        ResponseAPDU ctx = usim.base().transmit(new javax.smartcardio.CommandAPDU(
                0x00, 0x88, 0x00, 0x00, new byte[34], 256));
        Checks.check("P2=00 (GSM context) -> 9864", ctx.getSW(), 0x9864);
    }
}
