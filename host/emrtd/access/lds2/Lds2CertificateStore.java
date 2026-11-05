package card42.host.emrtd.access.lds2;

import java.security.cert.X509Certificate;
import java.util.List;

import card42.host.emrtd.access.LdsReader;
import card42.host.emrtd.lds.common.LdsFileUtil;
import card42.host.emrtd.lds.lds2.CertificateRecord;
import card42.host.emrtd.lds.lds2.CertificateRecordBuilder;
import card42.host.emrtd.lds.lds2.Lds2Record;
import card42.host.emrtd.pa.CscaKeyStore;
import card42.host.emrtd.pa.Lds2Verifier;
import card42.host.emrtd.transport.EmrtdTerminal;

/**
 * EF.Certificates reference management for LDS2 writing (Doc 9303-10 §5.1.2):
 * a Travel/Visa/Biometrics record refers to its LDS2 Signer certificate by the
 * one-byte {@code 5F38} record number, so the writer must either reuse an
 * existing certificate record or append a new one and use its number.
 *
 * <p>The signer certificate is validated against the LDS2 Signer profile
 * (Doc 9303-12 §7.1.2) and the trusted CSCA chain before it is written.  The
 * {@code 5F3A} country and serial are derived from the certificate, never from
 * a caller-supplied string, so a record cannot claim a different country/serial
 * than its certificate.
 */
public final class Lds2CertificateStore {

    /** The written/reused EF.Certificates record and its validated signer. */
    public static final class Result {
        public final int reference;
        public final CertificateRecord record;
        public final Lds2Verifier.CertificateCheck check;
        public final boolean appended;

        Result(int reference, CertificateRecord record,
               Lds2Verifier.CertificateCheck check, boolean appended) {
            this.reference = reference;
            this.record = record;
            this.check = check;
            this.appended = appended;
        }
    }

    private Lds2CertificateStore() {
    }

    /**
     * Validates {@code certificate} as the LDS2 Signer for {@code application}
     * and appends it unless the same X.509 bytes are already in EF.Certificates.
     *
     * @param application {@code travel}, {@code visa}, {@code biometrics}, or
     *                    null to accept any LDS2 Signer EKU
     * @param trust       trusted CSCA store; required for a write
     */
    public static Result findOrAppend(EmrtdTerminal terminal, X509Certificate certificate,
                                      String application, CscaKeyStore trust) throws Exception {
        if (trust == null) {
            throw new IllegalArgumentException(
                    "an LDS2 Signer certificate needs a CSCA trust store");
        }
        String country = Lds2Verifier.subjectCountry(certificate);
        if (country == null || country.length() != 2) {
            throw new IllegalArgumentException(
                    "LDS2 signer certificate has no two-letter subject countryName");
        }
        byte[] encoded = certificate.getEncoded();
        List<byte[]> records = LdsReader.readAllRecords(terminal,
                LdsFileUtil.sfi(LdsFileUtil.FID_CERTIFICATES), 1);
        for (int i = 0; i < records.size(); i++) {
            CertificateRecord record = (CertificateRecord) Lds2Record.parse(
                    Lds2Record.Kind.CERTIFICATE, records.get(i));
            if (record.certificate != null
                    && java.util.Arrays.equals(record.certificate, encoded)) {
                Lds2Verifier.CertificateCheck check = Lds2Verifier.checkCertificate(
                        certificate, record, application, trust);
                requireConformant(check);
                return new Result(i + 1, record, check, false);
            }
        }
        int reference = records.size() + 1;
        if (reference > 254) {
            throw new IllegalStateException("EF.Certificates record limit reached");
        }
        byte[] recordBytes = new CertificateRecordBuilder()
                .country(country)
                .serialNumber(certificate.getSerialNumber().toByteArray())
                .certificate(encoded)
                .build();
        CertificateRecord record = (CertificateRecord) Lds2Record.parse(
                Lds2Record.Kind.CERTIFICATE, recordBytes);
        Lds2Verifier.CertificateCheck check = Lds2Verifier.checkCertificate(
                certificate, record, application, trust);
        requireConformant(check);
        Lds2RecordWriter.append(terminal, LdsFileUtil.FID_CERTIFICATES, recordBytes);
        return new Result(reference, record, check, true);
    }

    private static void requireConformant(Lds2Verifier.CertificateCheck check) {
        if (!check.profileValid || !check.trusted) {
            throw new IllegalArgumentException("LDS2 signer certificate rejected: "
                    + String.join("; ", check.problems));
        }
    }
}
