package card42.usim;

import card42.common.ApduIo;
import card42.common.AppletBase;
import card42.common.InstallParams;
import card42.common.TransientBuffers;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

import org.globalplatform.Personalization;

/**
 * card42 USIM application, without any {@code uicc.*} dependency.
 *
 * <p>One instance carries the MF (with EF.DIR/EF.ICCID/EF.PL/EF.ARR and
 * DF.TELECOM) and the ADF USIM.  The instance is installed with the standard
 * USIM AID and the CardReset privilege, so a terminal that selects nothing
 * after reset still finds the MF (ETSI TS 102 221 §8.4.0).
 *
 * <p>Commands: SELECT (AID/FID/path), STATUS, READ/UPDATE BINARY (with SFI),
 * READ/UPDATE RECORD (all modes), GET RESPONSE, VERIFY and 3G/EPS/5G
 * AUTHENTICATE.  Personalization is the GP Personalization interface over
 * STORE DATA and ends in a READY lifecycle once the mandatory DGIs arrived.
 * Two ADM-gated diagnostics remain from phase 0: a Milenage vector command and
 * a platform report; both require a verified ADM.
 */
public final class UsimApplet extends AppletBase implements Personalization {

    private static final byte STATE_PERSONALISATION = 0;
    private static final byte STATE_READY = 1;

    private static final byte[] USIM_AID_PREFIX = {
        (byte) 0xA0, 0x00, 0x00, 0x00, (byte) 0x87, 0x10, 0x02
    };
    private static final byte INS_PHASE0_MILENAGE = (byte) 0xF0;
    private static final byte INS_PHASE0_PLATFORM = (byte) 0xF1;

    private final byte[] aid;
    private final short aidLength;
    private final UsimFileSystem fs;
    private final UsimKeys keys;
    private final Milenage milenage;
    private final UsimAka aka;
    private final UsimPerso perso;
    private final byte[] response;
    private byte lifecycle;
    private short expectedBlock;
    private short pendingOffset;
    private short pendingLength;

    private UsimApplet(byte[] installBuffer, short installOffset, byte installLength) {
        InstallParams params = new InstallParams();
        params.capture(installBuffer, installOffset, installLength);
        aidLength = params.aidLength();
        aid = new byte[aidLength];
        Util.arrayCopyNonAtomic(params.aid(), (short) 0, aid, (short) 0, aidLength);
        if (aidLength < USIM_AID_PREFIX.length
                || Util.arrayCompare(aid, (short) 0, USIM_AID_PREFIX, (short) 0,
                        (short) USIM_AID_PREFIX.length) != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        fs = new UsimFileSystem();
        keys = new UsimKeys();
        milenage = new Milenage();
        aka = new UsimAka(keys, milenage, fs);
        perso = new UsimPerso(fs, keys, milenage);
        response = TransientBuffers.makeByteArray((short) 128);
        lifecycle = STATE_PERSONALISATION;
        expectedBlock = 0;
    }

    public static void install(byte[] buffer, short offset, byte length) {
        UsimApplet applet = new UsimApplet(buffer, offset, length);
        applet.register(buffer, (short) (offset + 1), buffer[offset]);
    }

    // --- Selection -----------------------------------------------------------

    protected void onSelect(APDU apdu, byte[] apduBuffer) {
        keys.resetSession();
        fs.selectAdf();
        if (perso.isReady()) {
            aka.loadOpc();
        }
        pendingOffset = 0;
        pendingLength = 0;
        if ((apduBuffer[ISO7816.OFFSET_P2] & 0x0C) == 0x0C) {
            return;
        }
        sendResponse(apdu, fs.writeDirFcp(response, (short) 0, aid, aidLength), true);
    }

    /** SELECT FILE must reach this applet instead of being rejected as an AID miss. */
    protected boolean rejectUnmatchedSelect() {
        return false;
    }

    protected void onDeselect() {
        keys.resetSession();
        milenage.clear();
        fs.selectMf();
        pendingLength = 0;
    }

    protected void processCommand(APDU apdu, byte[] apduBuffer) {
        byte ins = apduBuffer[ISO7816.OFFSET_INS];
        if (ins == UsimTags.INS_GET_RESPONSE) {
            if (apduBuffer[ISO7816.OFFSET_P1] != 0 || apduBuffer[ISO7816.OFFSET_P2] != 0) {
                ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
            }
            if (pendingLength == 0) {
                ISOException.throwIt((short) 0x6A88);
            }
            sendResponse(apdu, pendingLength, false);
            return;
        }

        pendingOffset = 0;
        pendingLength = 0;
        switch (ins) {
        case UsimTags.INS_SELECT:
            selectFile(apdu, apduBuffer);
            return;
        case UsimTags.INS_STATUS:
            status(apdu, apduBuffer);
            return;
        case UsimTags.INS_READ_BINARY:
            readBinary(apdu, apduBuffer);
            return;
        case UsimTags.INS_UPDATE_BINARY:
            updateBinary(apdu, apduBuffer);
            return;
        case UsimTags.INS_READ_RECORD:
            readRecord(apdu, apduBuffer);
            return;
        case UsimTags.INS_UPDATE_RECORD:
            updateRecord(apdu, apduBuffer);
            return;
        case UsimTags.INS_VERIFY:
            verify(apdu, apduBuffer);
            return;
        case UsimTags.INS_AUTHENTICATE:
            authenticate(apdu, apduBuffer);
            return;
        case INS_PHASE0_MILENAGE:
            requireAdm();
            phase0Milenage(apdu, apduBuffer);
            return;
        case INS_PHASE0_PLATFORM:
            requireAdm();
            phase0Platform(apdu, apduBuffer);
            return;
        default:
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    // --- SELECT / STATUS -----------------------------------------------------

    private void selectFile(APDU apdu, byte[] apduBuffer) {
        short lc = ApduIo.receive(apdu, apduBuffer);
        byte p1 = apduBuffer[ISO7816.OFFSET_P1];
        if (p1 == 0x00) {
            if (lc == 0) {
                fs.selectMf();
            } else if (lc == 2) {
                fs.selectByFid(Util.getShort(apduBuffer, ISO7816.OFFSET_CDATA));
            } else {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
        } else if (p1 == 0x08) {
            fs.selectByPath(apduBuffer, ISO7816.OFFSET_CDATA, lc, true);
        } else if (p1 == 0x09) {
            fs.selectByPath(apduBuffer, ISO7816.OFFSET_CDATA, lc, false);
        } else if (p1 == 0x04) {
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        } else {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        if ((apduBuffer[ISO7816.OFFSET_P2] & 0x0C) == 0x0C) {
            return;
        }
        sendResponse(apdu, fs.writeCurrentFcp(response, (short) 0, aid, aidLength), true);
    }

    private void status(APDU apdu, byte[] apduBuffer) {
        if (apduBuffer[ISO7816.OFFSET_P1] != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        if ((apduBuffer[ISO7816.OFFSET_P2] & 0x0C) == 0x0C) {
            return;
        }
        sendResponse(apdu, fs.writeDirFcp(response, (short) 0, aid, aidLength), false);
    }

    // --- Transparent EF access ----------------------------------------------

    private UsimFile binaryTarget(byte[] apduBuffer, boolean sfiAllowed) {
        byte p1 = apduBuffer[ISO7816.OFFSET_P1];
        if ((p1 & 0x80) != 0) {
            if (!sfiAllowed) {
                ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
            }
            UsimFile ef = fs.bySfi((byte) (p1 & 0x1F));
            if (ef == null) {
                ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
            }
            fs.currentEf = ef;
            fs.currentRecord = 0;
            return ef;
        }
        if (fs.currentEf == null) {
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }
        return fs.currentEf;
    }

    private static short offset(byte[] apduBuffer) {
        byte p1 = apduBuffer[ISO7816.OFFSET_P1];
        if ((p1 & 0x80) != 0) {
            return (short) (apduBuffer[ISO7816.OFFSET_P2] & 0xFF);
        }
        return (short) (((p1 & 0x7F) << 8) | (apduBuffer[ISO7816.OFFSET_P2] & 0xFF));
    }

    private static short le(byte[] apduBuffer) {
        short le = (short) (apduBuffer[ISO7816.OFFSET_LC] & 0xFF);
        return le == 0 ? (short) 256 : le;
    }

    private void readBinary(APDU apdu, byte[] apduBuffer) {
        UsimFile ef = binaryTarget(apduBuffer, true);
        if (ef.structure != UsimFile.TRANSPARENT) {
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }
        UsimFile.requireAccess(ef.readAcl, keys.pin1AccessGranted(), keys.admVerified);
        short off = offset(apduBuffer);
        if (off < 0 || off >= ef.size()) {
            ISOException.throwIt((short) 0x6B00);
        }
        short available = (short) (ef.size() - off);
        short length = le(apduBuffer) < available ? le(apduBuffer) : available;
        Util.arrayCopyNonAtomic(ef.data, off, response, (short) 0, length);
        sendResponse(apdu, length, false);
    }

    private void updateBinary(APDU apdu, byte[] apduBuffer) {
        UsimFile ef = binaryTarget(apduBuffer, true);
        if (ef.structure != UsimFile.TRANSPARENT) {
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }
        UsimFile.requireAccess(ef.updateAcl, keys.pin1AccessGranted(), keys.admVerified);
        short off = offset(apduBuffer);
        short len = ApduIo.receive(apdu, apduBuffer);
        if (off < 0 || (short) (off + len) > ef.size()) {
            ISOException.throwIt((short) 0x6B00);
        }
        Util.arrayCopyNonAtomic(apduBuffer, ISO7816.OFFSET_CDATA, ef.data, off, len);
    }

    // --- Record EF access ----------------------------------------------------

    private void readRecord(APDU apdu, byte[] apduBuffer) {
        UsimFile ef = recordTarget(apduBuffer);
        UsimFile.requireAccess(ef.readAcl, keys.pin1AccessGranted(), keys.admVerified);
        byte rec = resolveRecord(ef, apduBuffer[ISO7816.OFFSET_P1],
                (byte) (apduBuffer[ISO7816.OFFSET_P2] & 0x07), false);
        short le = (short) (apduBuffer[ISO7816.OFFSET_LC] & 0xFF);
        if (le == 0) {
            le = 256;
        }
        if (le > ef.recordLength) {
            // srsue/TS 102 221 length discovery: tell the terminal the record
            // length instead of returning a short record with 9000.
            ISOException.throwIt((short) (0x6C00 | ef.recordLength));
        }
        fs.currentRecord = rec;
        Util.arrayCopyNonAtomic(ef.data, ef.recordOffset(rec), response, (short) 0, ef.recordLength);
        sendResponse(apdu, ef.recordLength, false);
    }

    private void updateRecord(APDU apdu, byte[] apduBuffer) {
        UsimFile ef = recordTarget(apduBuffer);
        UsimFile.requireAccess(ef.updateAcl, keys.pin1AccessGranted(), keys.admVerified);
        short len = ApduIo.receive(apdu, apduBuffer);
        if (len != ef.recordLength) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        byte rec = resolveRecord(ef, apduBuffer[ISO7816.OFFSET_P1],
                (byte) (apduBuffer[ISO7816.OFFSET_P2] & 0x07), false);
        Util.arrayCopyNonAtomic(apduBuffer, ISO7816.OFFSET_CDATA, ef.data, ef.recordOffset(rec), len);
        fs.currentRecord = rec;
    }

    private UsimFile recordTarget(byte[] apduBuffer) {
        byte sfi = (byte) (apduBuffer[ISO7816.OFFSET_P2] >>> 3);
        if (sfi != 0) {
            UsimFile ef = fs.bySfi(sfi);
            if (ef == null) {
                ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
            }
            fs.currentEf = ef;
            fs.currentRecord = 0;
        }
        UsimFile ef = fs.currentEf;
        if (ef == null) {
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }
        if (!ef.isRecord()) {
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }
        return ef;
    }

    private byte resolveRecord(UsimFile ef, byte p1, byte mode, boolean update) {
        short rec;
        switch (mode) {
        case 2: // NEXT
            rec = fs.currentRecord == 0 ? 1 : (short) (fs.currentRecord + 1);
            break;
        case 3: // PREVIOUS
            rec = fs.currentRecord == 0 ? ef.recordCount : (short) (fs.currentRecord - 1);
            break;
        case 4: // ABSOLUTE / CURRENT
            rec = p1 == 0 ? (fs.currentRecord == 0 ? 1 : fs.currentRecord) : p1;
            break;
        default:
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
            return 0;
        }
        if (rec < 1 || rec > ef.recordCount) {
            ISOException.throwIt((short) 0x6A83);
        }
        return (byte) rec;
    }

    // --- PIN / AUTHENTICATE --------------------------------------------------

    private void verify(APDU apdu, byte[] apduBuffer) {
        if (apduBuffer[ISO7816.OFFSET_P1] != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        byte ref = apduBuffer[ISO7816.OFFSET_P2];
        short lc = ApduIo.receive(apdu, apduBuffer);
        if (lc == 0) {
            ISOException.throwIt((short) (0x63C0 | keys.triesRemaining(ref)));
        }
        keys.verify(ref, apduBuffer, ISO7816.OFFSET_CDATA, lc);
    }

    private void authenticate(APDU apdu, byte[] apduBuffer) {
        if (!perso.isReady()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (!keys.pin1AccessGranted()) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        if (fs.currentDir.fid != UsimTags.FID_ADF_USIM) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (apduBuffer[ISO7816.OFFSET_P1] != 0
                || apduBuffer[ISO7816.OFFSET_P2] != UsimTags.AUTH_CONTEXT_3G) {
            ISOException.throwIt(UsimTags.SW_AUTH_CONTEXT_UNSUPPORTED);
        }
        short lc = ApduIo.receive(apdu, apduBuffer);
        short len = aka.process(apduBuffer, ISO7816.OFFSET_CDATA, lc, response, (short) 0);
        sendResponse(apdu, len, true);
    }

    // --- ADM-gated phase-0 diagnostics ---------------------------------------

    private void requireAdm() {
        if (!keys.admVerified) {
            ISOException.throwIt(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
    }

    private void phase0Milenage(APDU apdu, byte[] apduBuffer) {
        if (apduBuffer[ISO7816.OFFSET_P1] != 0 || apduBuffer[ISO7816.OFFSET_P2] != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_P1P2);
        }
        short lc = ApduIo.receive(apdu, apduBuffer);
        if (lc != Milenage.INPUT_LENGTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (!perso.isReady()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        milenage.compute(apduBuffer, ISO7816.OFFSET_CDATA, response, (short) 0);
        sendResponse(apdu, Milenage.OUTPUT_LENGTH, true);
    }

    private void phase0Platform(APDU apdu, byte[] apduBuffer) {
        short le = (short) (apduBuffer[ISO7816.OFFSET_LC] & 0xFF);
        if (le != 0 && le < 9) {
            ISOException.throwIt((short) 0x6C09);
        }
        response[0] = APDU.getProtocol();
        Util.setShort(response, (short) 1,
                JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
        Util.setShort(response, (short) 3,
                JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_RESET));
        Util.setShort(response, (short) 5,
                JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_TRANSIENT_DESELECT));
        Util.setShort(response, (short) 7, JCSystem.getMaxCommitCapacity());
        sendResponse(apdu, (short) 9, false);
    }

    // --- Personalization (GP Personalization) --------------------------------

    /**
     * STORE DATA, one block at a time (P2 = block index, P1.b8 = last block).
     * The SD passes the whole command, so the payload starts at inOff+5.
     */
    public short processData(byte[] inBuf, short inOff, short inLen,
                             byte[] outBuf, short outOff) {
        if (lifecycle == STATE_READY) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        byte p1 = inBuf[(short) (inOff + 2)];
        byte p2 = inBuf[(short) (inOff + 3)];
        if ((p2 & 0xFF) != expectedBlock) {
            ISOException.throwIt((short) 0x6A86);
        }
        if (p2 == 0) {
            perso.reset();
        }
        short lc = (short) (inBuf[(short) (inOff + 4)] & 0xFF);
        perso.feed(inBuf, (short) (inOff + 5), lc);
        expectedBlock++;
        if ((p1 & 0x80) != 0) {
            perso.finish();
            lifecycle = STATE_READY;
            // OPc derivation is deferred to the next SELECT: this callback runs
            // in the Security Domain's context and must not touch the AES engine.
        }
        return 0;
    }

    // --- Response transport --------------------------------------------------

    private void sendResponse(APDU apdu, short length, boolean commandData) {
        byte[] buffer = apdu.getBuffer();
        short leOffset = commandData
                ? (short) (ISO7816.OFFSET_CDATA + (buffer[ISO7816.OFFSET_LC] & 0xFF))
                : ISO7816.OFFSET_LC;
        short le = leOffset < buffer.length ? (short) (buffer[leOffset] & 0xFF) : 0;
        if (le == 0) {
            le = 256;
        }
        short platformLe = apdu.setOutgoing();
        if (commandData && le == 256) {
            // SELECT/STATUS/AUTHENTICATE: announce the response length and let
            // the terminal retrieve it with GET RESPONSE (ISO/IEC 7816-4
            // §5.3.4).  srsue sends case-3 APDUs and expects 61xx/9Fxx.
            pendingOffset = 0;
            pendingLength = length;
            short remaining = length > 255 ? 255 : length;
            ISOException.throwIt((short) (0x6100 | remaining));
        }
        if (platformLe > 0 && platformLe < le) {
            le = platformLe;
        }
        short chunk = length < le ? length : le;
        if (chunk > 0) {
            apdu.setOutgoingLength(chunk);
            apdu.sendBytesLong(response, pendingOffset, chunk);
        }
        pendingOffset += chunk;
        pendingLength = (short) (length - chunk);
        if (pendingLength > 0) {
            short remaining = pendingLength > 255 ? 255 : pendingLength;
            ISOException.throwIt((short) (0x6100 | remaining));
        }
    }
}
