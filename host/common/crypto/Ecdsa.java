package card42.host.common.crypto;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Self-contained ECDSA for eMRTD authentication (BSI TR-03110-3 A.7.4, BSI
 * TR-03111 §5.2): the signature is the TR-03111 <em>plain</em> format
 * {@code r || s}, which is what is carried in a CV certificate's {@code 5F37},
 * in the {@code EXTERNAL AUTHENTICATE} data, and in Active Authentication
 * (Doc 9303-11 §6.1.2.3).
 *
 * <p><b>The curve is always explicit.</b>  The P-256/SHA-256 profile
 * ({@link #signP256}, {@link #verifyP256}) is used by Terminal Authentication
 * and the CV certificate chain.  The P-384/SHA-384 profile ({@link #signP384},
 * {@link #verifyP384}) is used by Active Authentication.  There is deliberately
 * no default-curve overload.
 *
 * <p>Like {@link P256}/{@link P384}, it needs no external EC provider, so the
 * host eMRTD stack keeps working under the integration suites' module graph
 * (which omits {@code jdk.crypto.ec}).
 */
public final class Ecdsa {

    /** Plain-signature length for P-256: r (32) || s (32). */
    public static final int PLAIN_SIGNATURE_LENGTH_P256 = 64;
    /** Plain-signature length for P-384: r (48) || s (48). */
    public static final int PLAIN_SIGNATURE_LENGTH_P384 = 96;

    private Ecdsa() {
    }

    // --- P-256 / SHA-256 -----------------------------------------------------

    /** Signs a message with P-256/SHA-256 and returns the plain {@code r||s}. */
    public static byte[] signP256(byte[] message, BigInteger privateScalar,
                                  SecureRandom random) {
        return signHashP256(sha256(message), privateScalar, random);
    }

    /** Signs a precomputed 32-byte SHA-256 hash with P-256. */
    public static byte[] signHashP256(byte[] hash, BigInteger privateScalar,
                                      SecureRandom random) {
        BigInteger z = new BigInteger(1, hash);
        BigInteger n = P256.N;
        while (true) {
            BigInteger k = P256.randomScalar(random);
            P256.Point point = P256.scalarMult(k, P256.generator());
            BigInteger r = point.x.mod(n);
            if (r.signum() == 0) {
                continue;
            }
            BigInteger s = k.modInverse(n)
                    .multiply(z.add(r.multiply(privateScalar))).mod(n);
            if (s.signum() == 0) {
                continue;
            }
            return encode(r, s, 32);
        }
    }

    /** Verifies a P-256/SHA-256 plain {@code r||s} signature over a message. */
    public static boolean verifyP256(byte[] message, byte[] publicPointW, byte[] plainSignature) {
        return verifyHashP256(sha256(message), publicPointW, plainSignature);
    }

    /** Verifies a P-256 plain {@code r||s} signature over a precomputed SHA-256 hash. */
    public static boolean verifyHashP256(byte[] hash, byte[] publicPointW,
                                         byte[] plainSignature) {
        if (plainSignature == null || plainSignature.length != PLAIN_SIGNATURE_LENGTH_P256) {
            return false;
        }
        BigInteger n = P256.N;
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(plainSignature, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(plainSignature, 32, 64));
        if (r.signum() == 0 || r.compareTo(n) >= 0 || s.signum() == 0 || s.compareTo(n) >= 0) {
            return false;
        }
        P256.Point publicPoint;
        try {
            publicPoint = P256.decode(publicPointW);
        } catch (RuntimeException e) {
            return false;
        }
        BigInteger z = new BigInteger(1, hash);
        BigInteger w = s.modInverse(n);
        BigInteger u1 = z.multiply(w).mod(n);
        BigInteger u2 = r.multiply(w).mod(n);
        P256.Point result = P256.add(
                P256.scalarMult(u1, P256.generator()), P256.scalarMult(u2, publicPoint));
        return !result.infinity && result.x.mod(n).equals(r);
    }

    // --- P-384 / SHA-384 -----------------------------------------------------

    /** Signs a message with P-384/SHA-384 and returns the plain {@code r||s}. */
    public static byte[] signP384(byte[] message, BigInteger privateScalar,
                                  SecureRandom random) {
        return signHashP384(sha384(message), privateScalar, random);
    }

    /** Signs a precomputed 48-byte SHA-384 hash with P-384. */
    public static byte[] signHashP384(byte[] hash, BigInteger privateScalar,
                                      SecureRandom random) {
        BigInteger z = new BigInteger(1, hash);
        BigInteger n = P384.N;
        while (true) {
            BigInteger k = P384.randomScalar(random);
            P384.Point point = P384.scalarMult(k, P384.generator());
            BigInteger r = point.x.mod(n);
            if (r.signum() == 0) {
                continue;
            }
            BigInteger s = k.modInverse(n)
                    .multiply(z.add(r.multiply(privateScalar))).mod(n);
            if (s.signum() == 0) {
                continue;
            }
            return encode(r, s, 48);
        }
    }

    /** Verifies a P-384/SHA-384 plain {@code r||s} signature over a message. */
    public static boolean verifyP384(byte[] message, byte[] publicPointW, byte[] plainSignature) {
        return verifyHashP384(sha384(message), publicPointW, plainSignature);
    }

    /** Verifies a P-384 plain {@code r||s} signature over a precomputed SHA-384 hash. */
    public static boolean verifyHashP384(byte[] hash, byte[] publicPointW,
                                         byte[] plainSignature) {
        if (plainSignature == null || plainSignature.length != PLAIN_SIGNATURE_LENGTH_P384) {
            return false;
        }
        BigInteger n = P384.N;
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(plainSignature, 0, 48));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(plainSignature, 48, 96));
        if (r.signum() == 0 || r.compareTo(n) >= 0 || s.signum() == 0 || s.compareTo(n) >= 0) {
            return false;
        }
        P384.Point publicPoint;
        try {
            publicPoint = P384.decode(publicPointW);
        } catch (RuntimeException e) {
            return false;
        }
        BigInteger z = new BigInteger(1, hash);
        BigInteger w = s.modInverse(n);
        BigInteger u1 = z.multiply(w).mod(n);
        BigInteger u2 = r.multiply(w).mod(n);
        P384.Point result = P384.add(
                P384.scalarMult(u1, P384.generator()), P384.scalarMult(u2, publicPoint));
        return !result.infinity && result.x.mod(n).equals(r);
    }

    private static byte[] sha256(byte[] message) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(message);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static byte[] sha384(byte[] message) {
        try {
            return MessageDigest.getInstance("SHA-384").digest(message);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-384 is not available", e);
        }
    }

    private static byte[] encode(BigInteger r, BigInteger s, int width) {
        byte[] out = new byte[2 * width];
        copyFixed(r, out, 0, width);
        copyFixed(s, out, width, width);
        return out;
    }

    private static void copyFixed(BigInteger value, byte[] out, int off, int width) {
        byte[] raw = value.toByteArray();
        int start = raw.length > width ? raw.length - width : 0;
        int len = raw.length - start;
        System.arraycopy(raw, start, out, off + width - len, len);
    }
}
