package card42.host.emrtd.cli.command;

import card42.host.emrtd.lds.common.LdsFileUtil;
import card42.host.emrtd.lds.lds2.Lds2File;

/** The LDS2 application selected by {@code -app}. */
enum Lds2App {

    TRAVEL("travel", LdsFileUtil.AID_TRAVEL),
    VISA("visa", LdsFileUtil.AID_VISA),
    BIOMETRICS("biometrics", LdsFileUtil.AID_BIOMETRICS);

    final String option;
    final String aid;

    Lds2App(String option, String aid) {
        this.option = option;
        this.aid = aid;
    }

    static Lds2App forOption(String option) {
        for (Lds2App app : values()) {
            if (app.option.equals(option)) {
                return app;
            }
        }
        return null;
    }

    /** The default record selection, or null when the application has no record EF. */
    Lds2RecordOption defaultRecord() {
        switch (this) {
        case TRAVEL:
            return Lds2RecordOption.ENTRY;
        case VISA:
            return Lds2RecordOption.VISA;
        default:
            return null;
        }
    }

    boolean supports(Lds2File file) {
        switch (this) {
        case TRAVEL:
            return file == Lds2File.ENTRY || file == Lds2File.EXIT
                    || file == Lds2File.CERTIFICATES;
        case VISA:
            return file == Lds2File.VISA || file == Lds2File.CERTIFICATES;
        default:
            return file == Lds2File.BIOMETRICS;
        }
    }

    boolean supports(Lds2RecordOption record) {
        switch (this) {
        case TRAVEL:
            return record != Lds2RecordOption.VISA;
        case VISA:
            return record == Lds2RecordOption.VISA
                    || record == Lds2RecordOption.CERT
                    || record == Lds2RecordOption.ALL;
        default:
            return false;
        }
    }

    boolean supports(Lds2AppendSpec.Type type) {
        switch (this) {
        case TRAVEL:
            return type == Lds2AppendSpec.Type.ENTRY
                    || type == Lds2AppendSpec.Type.EXIT
                    || type == Lds2AppendSpec.Type.CERTIFICATE;
        case VISA:
            return type == Lds2AppendSpec.Type.VISA
                    || type == Lds2AppendSpec.Type.CERTIFICATE;
        default:
            return type == Lds2AppendSpec.Type.BIOMETRICS
                    || type == Lds2AppendSpec.Type.CERTIFICATE;
        }
    }
}
