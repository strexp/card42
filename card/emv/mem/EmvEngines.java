package card42.emv;

import card42.common.AesCmac;
import card42.common.RetailMac;

import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacard.security.SignatureMessageRecovery;
import javacardx.crypto.Cipher;

/* Package-shared crypto engines and helpers for the EMV applets.
 *
 * Every payment instance used to build its own MAC engines (EMVCrypto held one
 * RetailMac and one AesCmac), its own RandomData and its own SHA-1 MessageDigest.
 * With the production contact/contactless instances plus the test instances
 * (deploy/deploy-emv-test.conf: 04/06/08) that is up to five copies of each, and
 * an AesCmac carries a 256-byte transient CBC staging array per copy
 * (docs/specs/common/risks.md §2).  Only one applet instance processes a command
 * at a time, so one engine set for the whole package is enough - exactly the
 * argument that already produced card42.emrtd's MacEngines.
 *
 * <p>The objects are allocated once, from the EMV applet constructors during
 * installation; the lazy getters keep the pure-JVM unit tests (which construct
 * EMVCrypto directly) working.  The engines' "load the key once per session key"
 * caches still short-circuit while a session key is stable and simply reload when
 * another instance presents a different key.
 *
 * <p>The shared objects live in this applet package (not in card42.common), so
 * they belong to the EMV applet context: a shared library would have put them in
 * an implementation-defined context and broken the per-context CLEAR_ON_DESELECT
 * and transient-budget accounting (docs/specs/common/architecture.md, risks.md §2).
 *
 * @author card42
 */

final class EmvEngines {

    /** 3DES ISO/IEC 9797-1 algorithm 3 MAC (CV '5', EMV v4.4 Book 2 §8.1.2). */
    private static RetailMac retailMac;
    /** AES ISO/IEC 9797-1 algorithm 5 / CMAC (CV '6', EMV v4.4 Book 2 §8.1.2). */
    private static AesCmac aesCmac;
    /** Unpredictable-number source (GET CHALLENGE, CDA, DDA). */
    private static RandomData random;
    /** SHA-1 for the CDA Transaction Data Hash Code (EMV v4.4 Book 2 §6.6). */
    private static MessageDigest sha1;
    /** Shared ISO 9796-2 message-recovery signer (DDA/CDA). */
    private static SignatureMessageRecovery iso9796;
    private static boolean iso9796Tried;
    /** Shared raw RSA cipher for the enciphered offline PIN. */
    private static Cipher rsaNoPad;
    private static boolean rsaNoPadTried;

    private EmvEngines() {
    }

    /** Allocates the shared engines once, at install.  Idempotent. */
    static void init() {
        retailMac();
        aesCmac();
        random();
        sha1();
        iso9796();
        rsaNoPad();
    }

    static RetailMac retailMac() {
        if (retailMac == null) {
            retailMac = new RetailMac(TargetConfig.DES_MAC_ALG3_NATIVE);
        }
        return retailMac;
    }

    static AesCmac aesCmac() {
        if (aesCmac == null) {
            aesCmac = new AesCmac();
        }
        return aesCmac;
    }

    static RandomData random() {
        if (random == null) {
            random = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        }
        return random;
    }

    static MessageDigest sha1() {
        if (sha1 == null) {
            sha1 = MessageDigest.getInstance(MessageDigest.ALG_SHA, false);
        }
        return sha1;
    }

    /**
     * Shared ISO 9796-2 message-recovery signer.  Creating it once per package
     * (at install) keeps the object out of the Security Domain's
     * personalization transaction and avoids one signer per payment instance;
     * only one command is processed at a time, so the caller re-inits it.
     */
    static SignatureMessageRecovery iso9796() {
        if (!iso9796Tried) {
            iso9796Tried = true;
            if (TargetConfig.DDA_ISO9796_MR_NATIVE) {
                try {
                    iso9796 = (SignatureMessageRecovery) Signature.getInstance(
                            Signature.ALG_RSA_SHA_ISO9796_MR, false);
                } catch (Exception e) {
                    iso9796 = null;
                }
            }
        }
        return iso9796;
    }

    /** Shared raw RSA cipher for the enciphered offline PIN. */
    static Cipher rsaNoPad() {
        if (!rsaNoPadTried) {
            rsaNoPadTried = true;
            try {
                rsaNoPad = Cipher.getInstance(Cipher.ALG_RSA_NOPAD, false);
            } catch (Exception e) {
                rsaNoPad = null;
            }
        }
        return rsaNoPad;
    }
}
