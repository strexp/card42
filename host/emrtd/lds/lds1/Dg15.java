package card42.host.emrtd.lds.lds1;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.List;

import card42.host.common.codec.Der;
import card42.host.common.codec.Tags;

/**
 * Data group 15: the Active Authentication public key (ICAO Doc 9303-10 §4.7.15,
 * Doc 9303-11 §6.1.5).  DG15 = 6F { SubjectPublicKeyInfo }, an RFC 5280
 * SubjectPublicKeyInfo (H1.3).  The key is RSA (ISO/IEC 9796-2 Scheme 1 AA) or
 * an EC key (ECDSA AA, Doc 9303-11 §6.1.2.3).
 *
 * <p>The EC point is kept as the raw uncompressed point (P-256 or P-384) so
 * verification uses the self-contained {@code card42.host.common.crypto.Ecdsa}
 * and needs no external EC provider (the integration JVM does not always
 * expose SunEC).
 */
public final class Dg15 {

    private static final String OID_RSA = "1.2.840.113549.1.1.1";
    private static final String OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
    private static final String OID_SECP256R1 = "1.2.840.10045.3.1.7";
    private static final String OID_SECP384R1 = "1.3.132.0.34";

    /** {@link #ecCurve} for an RSA key. */
    public static final int EC_NONE = 0;
    /** {@link #ecCurve} for secp256r1 (P-256). */
    public static final int EC_P256 = 1;
    /** {@link #ecCurve} for secp384r1 (P-384). */
    public static final int EC_P384 = 2;

    public final PublicKey publicKey;
    /** True for an EC key (ECDSA Active Authentication). */
    public final boolean ecdsa;
    /** RSA modulus, or null for an ECDSA key. */
    public final BigInteger modulus;
    /** RSA public exponent, or null for an ECDSA key. */
    public final BigInteger exponent;
    /** EC uncompressed point {@code 04||X||Y}, or null for RSA. */
    public final byte[] ecPointW;
    /** EC named curve: {@link #EC_NONE}, {@link #EC_P256} or {@link #EC_P384}. */
    public final int ecCurve;

    private Dg15(PublicKey publicKey, boolean ecdsa, BigInteger modulus, BigInteger exponent,
                 byte[] ecPointW, int ecCurve) {
        this.publicKey = publicKey;
        this.ecdsa = ecdsa;
        this.modulus = modulus;
        this.exponent = exponent;
        this.ecPointW = ecPointW;
        this.ecCurve = ecCurve;
    }

    /** The EC coordinate length in bytes (32 for P-256, 48 for P-384). */
    public int ecCoordinateLength() {
        return ecCurve == EC_P384 ? 48 : ecCurve == EC_P256 ? 32 : 0;
    }

    /** The EC curve name for reports ("P-256"/"P-384"), or null for RSA. */
    public String ecCurveName() {
        return ecCurve == EC_P384 ? "P-384" : ecCurve == EC_P256 ? "P-256" : null;
    }

    /** Parses DG15: tag 6F containing a SubjectPublicKeyInfo (ICAO Doc 9303-10
     * §4.7.15; the AA public key, Doc 9303-11 §6.1.5). */
    public static Dg15 parse(byte[] dg15) {
        byte[] subjectPublicKeyInfo = Tags.find(dg15, 0x6F);
        if (subjectPublicKeyInfo == null) {
            throw new IllegalArgumentException("DG15 has no 6F SubjectPublicKeyInfo");
        }
        Der.Tlv sequence = Der.read(subjectPublicKeyInfo, 0);
        List<Der.Tlv> fields = Der.children(subjectPublicKeyInfo, sequence);
        List<Der.Tlv> algorithmIdentifier = Der.children(subjectPublicKeyInfo, fields.get(0));
        String algorithm = Der.oid(subjectPublicKeyInfo, algorithmIdentifier.get(0));
        try {
            if (OID_RSA.equals(algorithm)) {
                RSAPublicKey key = (RSAPublicKey) KeyFactory.getInstance("RSA")
                        .generatePublic(new X509EncodedKeySpec(subjectPublicKeyInfo));
                return new Dg15(key, false, key.getModulus(), key.getPublicExponent(), null,
                        EC_NONE);
            }
            if (!OID_EC_PUBLIC_KEY.equals(algorithm)) {
                throw new IllegalArgumentException("DG15 algorithm is not RSA or id-ecPublicKey");
            }
            // The AlgorithmIdentifier parameters name the curve; the BIT STRING
            // then holds 0x00 || 04 || X || Y (RFC 5480 / SEC1).
            String curveOid = algorithmIdentifier.size() > 1
                    ? Der.oid(subjectPublicKeyInfo, algorithmIdentifier.get(1)) : null;
            Der.Tlv bitString = fields.get(1);
            byte[] value = Der.value(subjectPublicKeyInfo, bitString);
            int curve;
            if (OID_SECP256R1.equals(curveOid) || (curveOid == null && value.length == 66)) {
                curve = EC_P256;
            } else if (OID_SECP384R1.equals(curveOid) || (curveOid == null && value.length == 98)) {
                curve = EC_P384;
            } else {
                throw new IllegalArgumentException("DG15 EC curve is not P-256 or P-384");
            }
            int coordinate = curve == EC_P384 ? 48 : 32;
            // RFC 5480 / SEC1: 0x00 || 0x04 || X || Y for an uncompressed point.
            if (value.length != 2 * coordinate + 2 || value[0] != 0x00 || value[1] != 0x04) {
                throw new IllegalArgumentException(
                        "DG15 EC point is not an uncompressed " + (curve == EC_P384
                                ? "P-384" : "P-256") + " key");
            }
            byte[] point = new byte[2 * coordinate + 1];
            System.arraycopy(value, 1, point, 0, point.length);
            return new Dg15(null, true, null, null, point, curve);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(
                    "DG15 is not a supported SubjectPublicKeyInfo", e);
        }
    }

    /** The AA RSA public key as a JDK key for signature verification (null for EC). */
    public PublicKey toPublicKey() {
        return publicKey;
    }
}
