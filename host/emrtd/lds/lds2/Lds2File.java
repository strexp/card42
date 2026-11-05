package card42.host.emrtd.lds.lds2;

/**
 * The LDS2 record EF and the record model it carries (ICAO Doc 9303-10 §5.1/
 * §5.2/§5.3).  The EF, not a display label, determines how its records are
 * parsed and how they are named in a report.
 */
public enum Lds2File {

    ENTRY(0x0101, Lds2Record.Kind.TRAVEL, "EF.EntryRecords (0101)"),
    EXIT(0x0102, Lds2Record.Kind.TRAVEL, "EF.ExitRecords (0102)"),
    VISA(0x0103, Lds2Record.Kind.VISA, "EF.VisaRecords (0103)"),
    CERTIFICATES(0x011A, Lds2Record.Kind.CERTIFICATE, "EF.Certificates (011A)"),
    BIOMETRICS(0x0201, Lds2Record.Kind.BIOMETRICS, "EF.Biometrics1 (0201)");

    /** The file identifier used by SELECT FILE. */
    public final int fid;
    /** The record parser selected by this EF. */
    public final Lds2Record.Kind kind;
    /** The stable report label. */
    public final String label;

    Lds2File(int fid, Lds2Record.Kind kind, String label) {
        this.fid = fid;
        this.kind = kind;
        this.label = label;
    }

    /** The EF for a file identifier, or null when it is not an LDS2 record EF. */
    public static Lds2File forFid(int fid) {
        for (Lds2File file : values()) {
            if (file.fid == fid) {
                return file;
            }
        }
        return null;
    }
}
