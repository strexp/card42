package javacard.framework;

import java.util.Arrays;

/** Minimal OwnerPIN test double for the pure-JVM unit suites. */
public class OwnerPIN {

    private final byte tryLimit;
    private byte[] pin;
    private byte remaining;
    private boolean verified;

    public OwnerPIN(byte tryLimit, byte maxPINSize) {
        this.tryLimit = tryLimit;
        remaining = tryLimit;
        pin = new byte[0];
    }

    public void update(byte[] buf, short off, byte len) {
        pin = Arrays.copyOfRange(buf, off, off + len);
        remaining = tryLimit;
        verified = false;
    }

    public boolean check(byte[] buf, short off, byte len) {
        if (remaining == 0) {
            return false;
        }
        boolean ok = pin.length == len && Arrays.equals(pin, Arrays.copyOfRange(buf, off, off + len));
        if (ok) {
            verified = true;
            remaining = tryLimit;
        } else {
            remaining--;
            verified = false;
        }
        return ok;
    }

    public boolean isVerified() {
        return verified;
    }

    public byte getTriesRemaining() {
        return remaining;
    }

    public void reset() {
        verified = false;
    }
}
