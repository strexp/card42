package card42.host.usim.cli;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

import javax.smartcardio.ResponseAPDU;

import card42.host.common.cli.CliSupport;
import card42.host.common.transport.Terminals;
import card42.host.common.util.Hex;
import card42.host.usim.codec.UsimCodec;
import card42.host.usim.crypto.Milenage;
import card42.host.usim.crypto.UsimAuc;
import card42.host.usim.tools.UsimPersoExporter;
import card42.host.usim.transport.UsimTerminal;

/** card42 USIM host CLI: inspection, EF access, PIN and AKA smoke tests. */
public final class Main {

    static final String VERSION = "1.0";

    private Main() {
    }

    public static void main(String[] args) {
        int code = run(args);
        if (code != 0) {
            System.exit(code);
        }
    }

    public static int run(String[] args) {
        try {
            return dispatch(args);
        } catch (Exception e) {
            return CliSupport.fail(e.toString());
        }
    }

    private static int dispatch(String[] args) throws Exception {
        if (args.length == 0) {
            return usage();
        }
        switch (args[0]) {
        case "version":
        case "-v":
        case "--version":
            System.out.println("card42-usim " + VERSION);
            return CliSupport.EXIT_OK;
        case "terminal":
            return terminal(Arrays.copyOfRange(args, 1, args.length));
        case "perso":
            return perso(Arrays.copyOfRange(args, 1, args.length));
        case "help":
        case "-h":
        case "--help":
            return usage();
        default:
            System.err.println("unknown command " + args[0]);
            return usage();
        }
    }

    private static int perso(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("usage: perso export [-script=<path>] | emit");
            return CliSupport.EXIT_USAGE;
        }
        if ("emit".equals(args[0])) {
            System.out.print(UsimPersoExporter.emit());
            return CliSupport.EXIT_OK;
        }
        if ("export".equals(args[0])) {
            UsimPersoExporter.main(Arrays.copyOfRange(args, 1, args.length));
            return CliSupport.EXIT_OK;
        }
        System.err.println("unknown perso subcommand " + args[0]);
        return CliSupport.EXIT_USAGE;
    }

    private static int terminal(String[] args) throws Exception {
        if (args.length < 2 || !"usim".equals(args[0])) {
            System.err.println("usage: terminal usim <info|read|write|verify|auth> [options]");
            return CliSupport.EXIT_USAGE;
        }
        String command = args[1];
        String host = option(args, "-host=", "pcsc");
        String script = option(args, "-script=", null);
        try (Terminals.Connection connection = Terminals.open(host, 10)) {
            UsimTerminal usim = new UsimTerminal(connection.terminal);
            switch (command) {
            case "info":
                return info(usim);
            case "read":
                return read(usim, option(args, "-fid=", "6F07"), option(args, "-rec=", null));
            case "write":
                return write(usim, args);
            case "verify":
                return verify(usim, args);
            case "auth":
                return auth(usim, script);
            default:
                System.err.println("unknown terminal usim command " + command);
                return CliSupport.EXIT_USAGE;
        }
        }
    }

    private static int info(UsimTerminal usim) {
        ResponseAPDU mf = usim.selectMf();
        System.out.println("MF        SW=" + sw(mf) + " FCP=" + Hex.format(mf.getData()));
        ResponseAPDU iccid = usim.readBinary((short) 0x2FE2);
        System.out.println("ICCID     " + (iccid.getSW() == 0x9000
                ? UsimCodec.iccidDigits(iccid.getData()) : sw(iccid)));
        ResponseAPDU adf = usim.selectUsim();
        System.out.println("ADF USIM  SW=" + sw(adf));
        ResponseAPDU imsi = usim.readBinary((short) 0x6F07);
        System.out.println("IMSI      " + (imsi.getSW() == 0x9000
                ? UsimCodec.imsiDigits(imsi.getData()) : sw(imsi)));
        ResponseAPDU spn = usim.readBinary((short) 0x6F46);
        System.out.println("SPN       " + (spn.getSW() == 0x9000
                ? UsimCodec.spnText(spn.getData()) : sw(spn)));
        ResponseAPDU ust = usim.readBinary((short) 0x6F38);
        if (ust.getSW() == 0x9000) {
            System.out.println("UST       " + Hex.format(ust.getData())
                    + " (service 33=" + UsimCodec.service(ust.getData(), 33) + ")");
        } else {
            System.out.println("UST       " + sw(ust));
        }
        ResponseAPDU ad = usim.readBinary((short) 0x6FAD);
        if (ad.getSW() == 0x9000) {
            System.out.println("EF.AD     MNC length=" + UsimCodec.mncLength(ad.getData()));
        } else {
            System.out.println("EF.AD     " + sw(ad));
        }
        ResponseAPDU status = usim.status();
        System.out.println("STATUS    SW=" + sw(status) + " FCP=" + Hex.format(status.getData()));
        return CliSupport.EXIT_OK;
    }

    private static int read(UsimTerminal usim, String fid, String rec) {
        short id = (short) Integer.parseInt(fid, 16);
        usim.selectUsim();
        ResponseAPDU r = rec == null ? usim.readBinary(id)
                : usim.readRecord(Integer.parseInt(rec), 0x04);
        System.out.println("SW=" + sw(r) + (r.getData().length == 0 ? "" : " data=" + Hex.format(r.getData())));
        return r.getSW() == 0x9000 ? CliSupport.EXIT_OK : 1;
    }

    private static int write(UsimTerminal usim, String[] args) {
        String adm = option(args, "-adm=", null);
        if (adm != null) {
            ResponseAPDU v = usim.verify(0x82, adm);
            System.out.println("VERIFY ADM SW=" + sw(v));
        }
        short fid = (short) Integer.parseInt(option(args, "-fid=", "6F46"), 16);
        byte[] data = Hex.parse(option(args, "-data=", ""));
        usim.selectUsim();
        ResponseAPDU r = usim.updateBinary(0, data);
        System.out.println("UPDATE BINARY SW=" + sw(r));
        return r.getSW() == 0x9000 ? CliSupport.EXIT_OK : 1;
    }

    private static int verify(UsimTerminal usim, String[] args) {
        String pin = option(args, "-pin=", "12345678");
        int ref = Integer.parseInt(option(args, "-ref=", "1"));
        usim.selectUsim();
        ResponseAPDU r = usim.verify(ref, pin);
        System.out.println("VERIFY SW=" + sw(r));
        return r.getSW() == 0x9000 ? CliSupport.EXIT_OK : 1;
    }

    private static int auth(UsimTerminal usim, String script) throws Exception {
        UsimPersoExporter.Entry e = script == null ? new UsimPersoExporter.Entry()
                : UsimPersoExporter.parse(Files.readAllLines(Path.of(script)));
        byte[] k = Hex.parse(e.k);
        byte[] opc = e.opc == null ? Milenage.opc(k, Hex.parse(e.op)) : Hex.parse(e.opc);
        UsimAuc auc = new UsimAuc(k, opc);
        usim.selectUsim();
        ResponseAPDU pin = usim.verify(1, e.pin1);
        System.out.println("VERIFY PIN1 SW=" + sw(pin));
        if (pin.getSW() != 0x9000) {
            return 1;
        }
        UsimAuc.Vector v = auc.next();
        System.out.println("RAND=" + Hex.format(v.rand));
        System.out.println("AUTN=" + Hex.format(v.autn));
        UsimTerminal.AkaResult result = usim.authenticate(v);
        System.out.println("AUTHENTICATE SW=" + Integer.toHexString(result.sw));
        if (result.success()) {
            System.out.println("RES=" + Hex.format(result.res));
            System.out.println("CK =" + Hex.format(result.ck));
            System.out.println("IK =" + Hex.format(result.ik));
            boolean ok = java.util.Arrays.equals(v.xres, result.res)
                    && java.util.Arrays.equals(v.ck, result.ck)
                    && java.util.Arrays.equals(v.ik, result.ik);
            System.out.println(ok ? "AKA MATCH" : "AKA MISMATCH");
            return ok ? CliSupport.EXIT_OK : 1;
        }
        if (result.synchronisationFailure()) {
            System.out.println("AUTS=" + Hex.format(result.auts));
            return 1;
        }
        return 1;
    }

    private static String option(String[] args, String prefix, String fallback) {
        for (String a : args) {
            if (a.startsWith(prefix)) {
                return a.substring(prefix.length());
            }
        }
        return fallback;
    }

    private static String sw(ResponseAPDU r) {
        return String.format("%04X", r.getSW());
    }

    private static int usage() {
        System.out.println("usage: card42-usim <command> [options]");
        System.out.println("  terminal usim info|read|write|verify|auth [-host=pcsc[:i]] [-script=file] [-fid=6F07] [-data=hex] [-pin=code] [-adm=code]");
        System.out.println("  perso export [-script=<path>] | emit");
        System.out.println("  version | help");
        return CliSupport.EXIT_USAGE;
    }
}
