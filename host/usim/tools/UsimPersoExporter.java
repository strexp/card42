package card42.host.usim.tools;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import card42.host.common.util.Hex;
import card42.host.usim.codec.UsimCodec;

/**
 * Builds the STORE DATA DGI stream for one USIM instance.
 *
 * <p>Script format (one item per line):
 * {@code @instance <AID>}, {@code @imsi <15 digits>}, {@code @iccid <20 digits>},
 * {@code @k <32 hex>} with either {@code @op <32 hex>} or {@code @opc <32 hex>},
 * {@code @pin1/@pin2/@adm <text>}, and optional {@code @sqn <12 hex>},
 * {@code @spn <text>}, {@code @mnc-len <2|3>}, {@code @dir-aid <hex>}.
 *
 * <p>An omitted {@code @pin1} or {@code @pin2} means that PIN is disabled
 * (TS 102 221 §9.5.2); the sample profile sets both, so the default card has
 * PIN1/PIN2 enabled.
 * {@code -emit} prints a complete example in that format.
 */
public final class UsimPersoExporter {

    private UsimPersoExporter() {
    }

    /** One script instance. */
    public static final class Entry {
        public String aid = "A0000000871002FFFFFFFF89FFFFFF";
        public String imsi = "999700000000001";
        public String iccid = "89997000000000000010";
        public String k = "465b5ce8b199b49faa5f0a2ee238a6bc";
        public String op = "cdc202d5123e20f62b6d676ac72cb318";
        public String opc;
        public String pin1 = "12345678";
        public String pin2 = "87654321";
        public String adm = "12345678";
        public String sqn = "000000000000";
        public String spn = "card42 USIM";
        public int mncLen = 2;
        public String dirAid;

        public Entry() {
        }
    }

    public static byte[] dgiSequence(Entry e) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        dgi(out, 0xE001, UsimCodec.iccid(e.iccid));
        dgi(out, 0xE002, UsimCodec.imsi(e.imsi));
        dgi(out, 0xE003, Hex.parse(e.k));
        if (e.opc != null) {
            dgi(out, 0xE005, Hex.parse(e.opc));
        } else {
            dgi(out, 0xE004, Hex.parse(e.op));
        }
        if (e.pin1 != null) {
            dgi(out, 0xE006, e.pin1.getBytes());
        }
        if (e.pin2 != null) {
            dgi(out, 0xE007, e.pin2.getBytes());
        }
        dgi(out, 0xE008, e.adm.getBytes());
        dgi(out, 0xE009, Hex.parse(e.sqn));
        dgi(out, 0xE00A, UsimCodec.spn(e.spn));
        dgi(out, 0xE00B, UsimCodec.administrativeData(e.mncLen));
        dgi(out, 0xE00C, UsimCodec.ust(19, 20, 21, 33, 42, 43, 71, 85));
        dgi(out, 0xE00D, new byte[2]);
        dgi(out, 0xE00E, fill(12, 0xFF));
        dgi(out, 0xE00F, fill(11, 0xFF));
        dgi(out, 0xE010, fill(14, 0xFF));
        dgi(out, 0xE011, fill(40, 0xFF));
        dgi(out, 0xE012, fill(40, 0xFF));
        dgi(out, 0xE013, fill(40, 0xFF));
        dgi(out, 0xE014, fill(24, 0xFF));
        dgi(out, 0xE015, fill(18, 0xFF));
        dgi(out, 0xE016, record(1, 54, fill(54, 0xFF)));
        dgi(out, 0xE017, record(1, 32, fill(32, 0xFF)));
        byte[] li = fill(8, 0xFF);
        li[0] = 'e';
        li[1] = 'n';
        dgi(out, 0xE018, li);
        dgi(out, 0xE019, new byte[] { 'e', 'n' });
        dgi(out, 0xE01A, record(1, 32, dirRecord(e.dirAid == null ? e.aid : e.dirAid)));
        dgi(out, 0xE0FF, new byte[0]);
        return out.toByteArray();
    }

    /** EF.DIR record: application template 61 { 4F AID }, padded with FF. */
    private static byte[] dirRecord(String aidHex) {
        byte[] aid = Hex.parse(aidHex);
        byte[] rec = fill(32, 0xFF);
        rec[0] = 0x61;
        rec[1] = (byte) (aid.length + 2);
        rec[2] = 0x4F;
        rec[3] = (byte) aid.length;
        System.arraycopy(aid, 0, rec, 4, aid.length);
        return rec;
    }

    private static byte[] record(int number, int length, byte[] body) {
        byte[] out = new byte[length + 1];
        out[0] = (byte) number;
        System.arraycopy(body, 0, out, 1, length);
        return out;
    }

    private static byte[] fill(int length, int value) {
        byte[] out = new byte[length];
        java.util.Arrays.fill(out, (byte) value);
        return out;
    }

    private static void dgi(ByteArrayOutputStream out, int dgi, byte[] value) {
        out.write((dgi >>> 8) & 0xFF);
        out.write(dgi & 0xFF);
        if (value.length >= 0xFF) {
            out.write(0xFF);
            out.write((value.length >>> 8) & 0xFF);
            out.write(value.length & 0xFF);
        } else {
            out.write(value.length);
        }
        out.write(value, 0, value.length);
    }

    public static String emit() {
        StringBuilder sb = new StringBuilder();
        Entry e = new Entry();
        sb.append("# card42 USIM personalization script (test values only).\n");
        sb.append("@instance ").append(e.aid).append('\n');
        sb.append("@imsi ").append(e.imsi).append('\n');
        sb.append("@iccid ").append(e.iccid).append('\n');
        sb.append("@k ").append(e.k).append('\n');
        sb.append("@op ").append(e.op).append('\n');
        sb.append("@pin1 ").append(e.pin1).append('\n');
        sb.append("@pin2 ").append(e.pin2).append('\n');
        sb.append("@adm ").append(e.adm).append('\n');
        sb.append("@sqn ").append(e.sqn).append('\n');
        sb.append("@spn ").append(e.spn).append('\n');
        sb.append("@mnc-len ").append(e.mncLen).append('\n');
        return sb.toString();
    }

    public static Entry parse(List<String> lines) {
        Entry e = new Entry();
        // Omitted @pin1/@pin2 means the PIN is disabled; do not inherit the
        // sample values used by emit().
        e.pin1 = null;
        e.pin2 = null;
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split("\\s+", 2);
            String value = parts.length > 1 ? parts[1].trim() : "";
            switch (parts[0]) {
            case "@instance": e.aid = value; break;
            case "@imsi": e.imsi = value; break;
            case "@iccid": e.iccid = value; break;
            case "@k": e.k = value; break;
            case "@op": e.op = value; e.opc = null; break;
            case "@opc": e.opc = value; break;
            case "@pin1": e.pin1 = value; break;
            case "@pin2": e.pin2 = value; break;
            case "@adm": e.adm = value; break;
            case "@sqn": e.sqn = value; break;
            case "@spn": e.spn = value; break;
            case "@mnc-len": e.mncLen = Integer.parseInt(value); break;
            case "@dir-aid": e.dirAid = value; break;
            default:
                throw new IllegalArgumentException("unknown directive " + parts[0]);
            }
        }
        return e;
    }

    /** CLI: {@code -script=<path>} or {@code -emit}. */
    public static void main(String[] args) throws Exception {
        String script = null;
        boolean emit = false;
        for (String a : args) {
            if (a.startsWith("-script=")) {
                script = a.substring("-script=".length());
            } else if ("-emit".equals(a)) {
                emit = true;
            }
        }
        if (emit) {
            System.out.print(emit());
            return;
        }
        Entry e = script == null ? new Entry() : parse(Files.readAllLines(Path.of(script)));
        System.out.println(e.aid + " " + Hex.format(dgiSequence(e)).replace(" ", ""));
    }
}
