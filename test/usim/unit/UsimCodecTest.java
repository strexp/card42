package card42.test;

import java.util.Arrays;

import card42.host.common.util.Hex;
import card42.host.usim.codec.UsimCodec;

/** EF codecs: ICCID/IMSI/SPN/AD/UST/PLMN. */
final class UsimCodecTest {

    private UsimCodecTest() {
    }

    static void run() {
        System.out.println("UsimCodec");
        byte[] iccid = UsimCodec.iccid("89997000000000000010");
        Asserts.eq("89997000000000000010", UsimCodec.iccidDigits(iccid), "ICCID round-trip");
        Asserts.bytes(Hex.parse("98990700000000000001"), iccid, "ICCID BCD order");

        byte[] imsi = UsimCodec.imsi("999700000000001");
        Asserts.eq("999700000000001", UsimCodec.imsiDigits(imsi), "IMSI round-trip");
        Asserts.eq(8, imsi[0], "IMSI significant length");
        Asserts.bytes(Hex.parse("089999070000000010"), imsi, "IMSI odd indicator + BCD");
        Asserts.eq("001010000123456",
                UsimCodec.imsiDigits(Hex.parse("080910100000214365")),
                "IMSI decode of pySim/TS 31.102 reference vector");

        byte[] spn = UsimCodec.spn("card42 USIM");
        Asserts.eq("card42 USIM", UsimCodec.spnText(spn), "SPN round-trip");
        Asserts.eq(17, spn.length, "SPN fixed size");

        byte[] ad = UsimCodec.administrativeData(2);
        Asserts.eq(2, UsimCodec.mncLength(ad), "MNC length in EF.AD");
        Asserts.eq(16, ad.length, "EF.AD allocated size");

        byte[] ust = UsimCodec.ust(19, 33, 85);
        Asserts.check(UsimCodec.service(ust, 19), "UST SPN bit");
        Asserts.check(UsimCodec.service(ust, 33), "UST mandatory bit 33");
        Asserts.check(UsimCodec.service(ust, 85), "UST EPS bit");
        Asserts.check(!UsimCodec.service(ust, 27), "GSM access stays clear");
        UsimCodec.setService(ust, 19, false);
        Asserts.check(!UsimCodec.service(ust, 19), "service bit can be cleared");

        Asserts.bytes(Hex.parse("64F000"), UsimCodec.plmn(460, "00"), "PLMN 460/00");
        Asserts.bytes(Hex.parse("64F007"), UsimCodec.plmn(460, "07"), "PLMN 460/07 (2-digit MNC pads F)");
        Asserts.bytes(Hex.parse("99F970"), UsimCodec.plmn(999, "70"), "PLMN 999/70");
    }
}
