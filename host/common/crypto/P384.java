package card42.host.common.crypto;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Self-contained P-384 (secp384r1) arithmetic for ECDSA Active Authentication
 * (ICAO Doc 9303-11 §6.1.2.3, BSI TR-03111 §4.3).  It mirrors {@link P256} and
 * needs no external EC provider, so the host eMRTD stack keeps working under
 * the integration suites' module graph (which omits {@code jdk.crypto.ec}).
 */
public final class P384 {

    public static final BigInteger P = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
                    + "FFFFFFFF0000000000000000FFFFFFFF", 16);
    public static final BigInteger A = P.subtract(BigInteger.valueOf(3));
    public static final BigInteger B = new BigInteger(
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
                    + "C656398D8A2ED19D2A85C8EDD3EC2AEF", 16);
    public static final BigInteger GX = new BigInteger(
            "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
                    + "5502F25DBF55296C3A545E3872760AB7", 16);
    public static final BigInteger GY = new BigInteger(
            "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
                    + "0A60B1CE1D7E819D7A431D7C90EA0E5F", 16);
    public static final BigInteger N = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
                    + "581A0DB248B0A77AECEC196ACCC52973", 16);

    /** An affine point; {@code infinity} marks the identity. */
    public static final class Point {
        public final BigInteger x;
        public final BigInteger y;
        public final boolean infinity;

        public Point(BigInteger x, BigInteger y) {
            this.x = x;
            this.y = y;
            this.infinity = false;
        }

        private Point() {
            this.x = BigInteger.ZERO;
            this.y = BigInteger.ZERO;
            this.infinity = true;
        }

        public static final Point INFINITY = new Point();
    }

    private P384() {
    }

    public static Point generator() {
        return new Point(GX, GY);
    }

    /** Affine point addition (with doubling and the inverse case). */
    public static Point add(Point p, Point q) {
        if (p.infinity) {
            return q;
        }
        if (q.infinity) {
            return p;
        }
        if (p.x.equals(q.x)) {
            if (p.y.add(q.y).mod(P).signum() == 0) {
                return Point.INFINITY;
            }
            return doublePoint(p);
        }
        BigInteger lambda = q.y.subtract(p.y)
                .multiply(q.x.subtract(p.x).modInverse(P)).mod(P);
        BigInteger x3 = lambda.multiply(lambda).subtract(p.x).subtract(q.x).mod(P);
        BigInteger y3 = lambda.multiply(p.x.subtract(x3)).subtract(p.y).mod(P);
        return new Point(x3, y3);
    }

    public static Point doublePoint(Point p) {
        if (p.infinity || p.y.signum() == 0) {
            return Point.INFINITY;
        }
        BigInteger lambda = p.x.multiply(p.x).multiply(BigInteger.valueOf(3)).add(A)
                .multiply(p.y.shiftLeft(1).modInverse(P)).mod(P);
        BigInteger x3 = lambda.multiply(lambda).subtract(p.x.shiftLeft(1)).mod(P);
        BigInteger y3 = lambda.multiply(p.x.subtract(x3)).subtract(p.y).mod(P);
        return new Point(x3, y3);
    }

    /** Double-and-add scalar multiplication. */
    public static Point scalarMult(BigInteger k, Point p) {
        BigInteger e = k.mod(N);
        Point result = Point.INFINITY;
        Point addend = p;
        while (e.signum() > 0) {
            if (e.testBit(0)) {
                result = add(result, addend);
            }
            addend = doublePoint(addend);
            e = e.shiftRight(1);
        }
        return result;
    }

    public static boolean isOnCurve(Point p) {
        if (p.infinity) {
            return true;
        }
        BigInteger lhs = p.y.multiply(p.y).mod(P);
        BigInteger rhs = p.x.multiply(p.x).multiply(p.x)
                .add(A.multiply(p.x)).add(B).mod(P);
        return lhs.equals(rhs);
    }

    /** Uncompressed encoding {@code 0x04 || x(48) || y(48)}. */
    public static byte[] encode(Point p) {
        byte[] out = new byte[97];
        out[0] = 0x04;
        copyFixed(p.x, out, 1);
        copyFixed(p.y, out, 49);
        return out;
    }

    /**
     * Decodes an uncompressed point and rejects anything that is not a valid
     * affine point of P-384: a bad prefix/length, a coordinate outside [0, p),
     * or a point off the curve (BSI TR-03110-3 A.3.4.1 / TR-03111 §4.3.3).
     */
    public static Point decode(byte[] encoded) {
        if (encoded.length != 97 || encoded[0] != 0x04) {
            throw new IllegalArgumentException("not an uncompressed P-384 point");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 49));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 49, 97));
        if (x.compareTo(P) >= 0 || y.compareTo(P) >= 0) {
            throw new IllegalArgumentException("P-384 coordinate is not reduced");
        }
        Point point = new Point(x, y);
        if (!isOnCurve(point)) {
            throw new IllegalArgumentException("point is not on the P-384 curve");
        }
        return point;
    }

    /** The x-coordinate as the 48-byte shared secret. */
    public static byte[] x(Point p) {
        byte[] out = new byte[48];
        copyFixed(p.x, out, 0);
        return out;
    }

    /** A uniform random scalar in [1, n-1]. */
    public static BigInteger randomScalar(SecureRandom random) {
        byte[] buf = new byte[48];
        BigInteger k;
        do {
            random.nextBytes(buf);
            k = new BigInteger(1, buf);
        } while (k.signum() == 0 || k.compareTo(N) >= 0);
        return k;
    }

    private static void copyFixed(BigInteger value, byte[] out, int off) {
        byte[] raw = value.toByteArray();
        int start = raw.length > 48 ? raw.length - 48 : 0;
        int len = raw.length - start;
        System.arraycopy(raw, start, out, off + 48 - len, len);
    }
}
