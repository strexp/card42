package card42.host.emrtd.cli.command;

import card42.host.emrtd.lds.lds2.Lds2File;

/** The {@code -record} selection of an LDS2 application. */
enum Lds2RecordOption {

    ENTRY("entry"),
    EXIT("exit"),
    VISA("visa"),
    CERT("cert"),
    ALL("all");

    final String option;

    Lds2RecordOption(String option) {
        this.option = option;
    }

    static Lds2RecordOption forOption(String option) {
        for (Lds2RecordOption record : values()) {
            if (record.option.equals(option)) {
                return record;
            }
        }
        return null;
    }

    boolean includes(Lds2File file) {
        switch (this) {
        case ENTRY:
            return file == Lds2File.ENTRY;
        case EXIT:
            return file == Lds2File.EXIT;
        case VISA:
            return file == Lds2File.VISA;
        case CERT:
            return file == Lds2File.CERTIFICATES;
        default:
            return file != Lds2File.BIOMETRICS;
        }
    }
}
