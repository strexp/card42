package card42.host.usim.codec;

import card42.host.common.util.Hex;

/** USIM elementary-file codecs (ETSI TS 102 221 §13.2, 3GPP TS 31.102 §4.2). */
public final class UsimCodec {

    private UsimCodec() {
    }

    // --- EF.ICCID (2FE2): BCD, digits nibble-swapped, left justified ---------

    public static byte[] iccid(String digits) {
        if (!digits.matches("[0-9]{20}")) {
            throw new IllegalArgumentException("ICCID must be 20 decimal digits");
        }
        return swappedBcd(digits, 10);
    }

    public static String iccidDigits(byte[] ef) {
        if (ef.length != 10) {
            throw new IllegalArgumentException("EF.ICCID must be 10 bytes");
        }
        return digits(ef, 0, ef.length, 20);
    }

    // --- EF.IMSI (6F07): length byte + 8 BCD bytes (3GPP TS 31.102 §4.2.2) ----
    //
    // The first nibble of the BCD body is the odd/even indicator (bit 4 set for
    // an odd number of IMSI digits), followed by the digits themselves.  The
    // length byte counts the BCD bytes (always 8), not the digits.

    public static byte[] imsi(String digits) {
        if (!digits.matches("[0-9]{15}")) {
            throw new IllegalArgumentException("IMSI must be 15 decimal digits");
        }
        int odd = digits.length() & 1;
        // 15 digits + indicator = 16 nibbles; swappedBcd() stores the first
        // nibble in the low half of the first byte, as TS 31.102 requires.
        String packed = Integer.toHexString((odd << 3) | 1) + digits;
        byte[] out = new byte[9];
        out[0] = 8;
        byte[] body = swappedBcd(packed, 8);
        System.arraycopy(body, 0, out, 1, 8);
        return out;
    }

    public static String imsiDigits(byte[] ef) {
        if (ef.length != 9) {
            throw new IllegalArgumentException("EF.IMSI must be 9 bytes");
        }
        int first = ef[1] & 0xFF;
        int odd = (first >>> 3) & 1;
        int count = (ef.length - 1) * 2 - 1; // one nibble is the indicator
        if (odd == 0) {
            count--; // an even IMSI uses half of the last byte
        }
        StringBuilder sb = new StringBuilder();
        boolean skippedIndicator = false;
        for (int i = 1; i < ef.length && sb.length() < count; i++) {
            int lo = ef[i] & 0x0F;
            int hi = (ef[i] >>> 4) & 0x0F;
            if (!skippedIndicator) {
                skippedIndicator = true;
            } else if (sb.length() < count) {
                sb.append((char) ('0' + lo));
            }
            if (sb.length() < count) {
                sb.append((char) ('0' + hi));
            }
        }
        return sb.toString();
    }

    // --- EF.SPN (6F46): display condition + 7-bit GSM alphabet bytes ----------

    public static byte[] spn(String name) {
        byte[] out = new byte[17];
        out[0] = 1;
        for (int i = 1; i < out.length; i++) {
            out[i] = (byte) 0xFF;
        }
        for (int i = 0; i < name.length() && i < 16; i++) {
            char c = name.charAt(i);
            if (c > 0x7F) {
                throw new IllegalArgumentException("SPN must be GSM 7-bit text");
            }
            out[i + 1] = (byte) c;
        }
        return out;
    }

    public static String spnText(byte[] ef) {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i < ef.length; i++) {
            int b = ef[i] & 0xFF;
            if (b == 0xFF) {
                break;
            }
            sb.append((char) b);
        }
        return sb.toString();
    }

    // --- EF.AD (6FAD): operation mode + MNC length ---------------------------

    public static byte[] administrativeData(int mncLength) {
        if (mncLength != 2 && mncLength != 3) {
            throw new IllegalArgumentException("MNC length must be 2 or 3");
        }
        byte[] out = new byte[16];
        out[0] = 0x01; // normal operation + specific facilities
        out[3] = (byte) mncLength;
        return out;
    }

    public static int mncLength(byte[] efAd) {
        return efAd.length >= 4 ? efAd[3] & 0xFF : 0;
    }

    // --- EF.UST (6F38): service bits (3GPP TS 31.102 §4.2.8) -----------------

    public static byte[] ust(int... services) {
        byte[] out = new byte[16];
        for (int s : services) {
            setService(out, s, true);
        }
        return out;
    }

    public static void setService(byte[] ust, int service, boolean available) {
        int index = (service - 1) / 8;
        int bit = (service - 1) % 8;
        if (index < 0 || index >= ust.length) {
            throw new IllegalArgumentException("UST too short for service " + service);
        }
        if (available) {
            ust[index] |= (byte) (1 << bit);
        } else {
            ust[index] &= (byte) ~(1 << bit);
        }
    }

    public static boolean service(byte[] ust, int service) {
        int index = (service - 1) / 8;
        int bit = (service - 1) % 8;
        return index < ust.length && (ust[index] & (1 << bit)) != 0;
    }

    // --- EF.PLMNwAcT (6F60 and relatives): 3-byte PLMN + 2 access bytes -------

    /**
     * PLMN coding of TS 24.008: octet1 = MCC digit2 || MCC digit1,
     * octet2 = MNC digit3 || MCC digit3, octet3 = MNC digit1 || MNC digit2.
     * A two-digit MNC pads its third digit with 'F'.
     */
    public static byte[] plmn(int mcc, String mnc) {
        if (mcc < 0 || mcc > 999 || !mnc.matches("[0-9]{2,3}")) {
            throw new IllegalArgumentException("PLMN needs a 3-digit MCC and 2/3-digit MNC");
        }
        String m = String.format("%03d", mcc);
        int mnc3 = mnc.length() == 2 ? 0x0F : mnc.charAt(2) - '0';
        byte[] out = new byte[3];
        out[0] = (byte) (((m.charAt(1) - '0') << 4) | (m.charAt(0) - '0'));
        out[1] = (byte) ((mnc3 << 4) | (m.charAt(2) - '0'));
        out[2] = (byte) (((mnc.charAt(0) - '0') << 4) | (mnc.charAt(1) - '0'));
        return out;
    }

    // --- Helpers -------------------------------------------------------------

    private static byte[] swappedBcd(String digits, int bytes) {
        byte[] out = new byte[bytes];
        for (int i = 0; i < bytes; i++) {
            int lo = Character.digit(digits.charAt(2 * i), 16);
            int hi = Character.digit(digits.charAt(2 * i + 1), 16);
            out[i] = (byte) (lo | (hi << 4));
        }
        return out;
    }

    private static String digits(byte[] b, int off, int len, int count) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len && sb.length() < count; i++) {
            int lo = b[off + i] & 0x0F;
            int hi = (b[off + i] >>> 4) & 0x0F;
            sb.append(lo == 0x0F ? 'F' : (char) ('0' + lo));
            if (sb.length() < count) {
                sb.append(hi == 0x0F ? 'F' : (char) ('0' + hi));
            }
        }
        return sb.toString();
    }

    public static byte[] hex(String s) {
        return Hex.parse(s);
    }
}
