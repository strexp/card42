package card42.host.usim.transport;

import java.io.ByteArrayOutputStream;

import javax.smartcardio.CardChannel;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;

import card42.host.common.transport.Terminal;
import card42.host.common.util.Hex;
import card42.host.usim.crypto.UsimAuc;

/**
 * USIM terminal helper: selection, EF access, PIN and AUTHENTICATE.
 *
 * <p>The class deliberately uses the shared {@link Terminal} so T=0 response
 * retrieval (61xx/6Cxx) behaves identically to the rest of this project.
 */
public final class UsimTerminal {

    public static final String USIM_AID = "A0000000871002FFFFFFFF89FFFFFF";

    private final Terminal terminal;

    public UsimTerminal(Terminal terminal) {
        this.terminal = terminal;
    }

    public UsimTerminal(CardChannel channel) {
        this(new Terminal(channel));
    }

    public Terminal base() {
        return terminal;
    }

    public ResponseAPDU selectUsim() {
        try {
            return terminal.select(USIM_AID);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public ResponseAPDU selectMf() {
        return transmit(new CommandAPDU(0x00, 0xA4, 0x00, 0x04, Hex.parse("3F00"), 256));
    }

    public ResponseAPDU select(short fid) {
        return transmit(new CommandAPDU(0x00, 0xA4, 0x00, 0x04,
                new byte[] { (byte) (fid >>> 8), (byte) fid }, 256));
    }

    public ResponseAPDU selectPath(byte[] path) {
        return transmit(new CommandAPDU(0x00, 0xA4, 0x08, 0x04, path, 256));
    }

    public ResponseAPDU status() {
        return transmit(new CommandAPDU(0x00, 0xC2, 0x00, 0x00, 256));
    }

    public ResponseAPDU readBinary(int le) {
        return transmit(new CommandAPDU(0x00, 0xB0, 0x00, 0x00, le));
    }

    public ResponseAPDU readBinary(short fid) {
        ResponseAPDU sel = select(fid);
        require(sel, "SELECT " + Integer.toHexString(fid));
        return readBinary(256);
    }

    public ResponseAPDU readBinarySfi(int sfi, int offset, int le) {
        return transmit(new CommandAPDU(0x00, 0xB0, 0x80 | (sfi & 0x1F), offset & 0xFF, le));
    }

    public ResponseAPDU updateBinary(int offset, byte[] data) {
        return transmit(new CommandAPDU(0x00, 0xD6, (offset >>> 8) & 0x7F, offset & 0xFF, data));
    }

    public ResponseAPDU readRecord(int record, int mode) {
        return transmit(new CommandAPDU(0x00, 0xB2, record, mode, 256));
    }

    public ResponseAPDU updateRecord(int record, int mode, byte[] data) {
        return transmit(new CommandAPDU(0x00, 0xDC, record, mode, data));
    }

    public ResponseAPDU verify(int reference, String pin) {
        return transmit(new CommandAPDU(0x00, 0x20, 0x00, reference, pin.getBytes()));
    }

    /** AUTHENTICATE (P2=81) with one AuC vector. */
    public AkaResult authenticate(UsimAuc.Vector vector) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x10);
        body.write(vector.rand, 0, vector.rand.length);
        body.write(0x10);
        body.write(vector.autn, 0, vector.autn.length);
        ResponseAPDU r = transmit(new CommandAPDU(0x00, 0x88, 0x00, 0x81,
                body.toByteArray(), 256));
        return new AkaResult(r);
    }

    public ResponseAPDU transmit(CommandAPDU apdu) {
        try {
            return terminal.transmit(apdu);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public static void require(ResponseAPDU r, String what) {
        if (r.getSW() != 0x9000) {
            throw new IllegalStateException(what + " -> " + Integer.toHexString(r.getSW()));
        }
    }

    /** AUTHENTICATE outcome: success, synchronisation failure or error status. */
    public static final class AkaResult {
        public final int sw;
        public final byte[] res;
        public final byte[] ck;
        public final byte[] ik;
        public final byte[] auts;

        AkaResult(ResponseAPDU r) {
            sw = r.getSW();
            byte[] d = r.getData();
            byte[] resTmp = null;
            byte[] ckTmp = null;
            byte[] ikTmp = null;
            byte[] autsTmp = null;
            if (sw == 0x9000 && d.length > 2 && d[0] == (byte) 0xDB) {
                int resLen = d[1] & 0xFF;
                resTmp = java.util.Arrays.copyOfRange(d, 2, 2 + resLen);
                int p = 2 + resLen;
                int ckLen = d[p++] & 0xFF;
                ckTmp = java.util.Arrays.copyOfRange(d, p, p + ckLen);
                p += ckLen;
                int ikLen = d[p++] & 0xFF;
                ikTmp = java.util.Arrays.copyOfRange(d, p, p + ikLen);
            } else if (sw == 0x9000 && d.length > 2 && d[0] == (byte) 0xDC) {
                autsTmp = java.util.Arrays.copyOfRange(d, 2, d.length);
            }
            res = resTmp;
            ck = ckTmp;
            ik = ikTmp;
            auts = autsTmp;
        }

        public boolean success() {
            return sw == 0x9000 && res != null;
        }

        public boolean synchronisationFailure() {
            return sw == 0x9000 && auts != null;
        }
    }
}
