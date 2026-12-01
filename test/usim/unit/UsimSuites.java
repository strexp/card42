package card42.test;

/** USIM-only pure-JVM suites. */
final class UsimSuites {

    private UsimSuites() {
    }

    static void run() throws Exception {
        System.out.println();
        System.out.println("== usim: crypto / codec / state ==");
        UsimMilenageTest.run();
        UsimCodecTest.run();
        UsimSqnTest.run();

        System.out.println();
        System.out.println("== usim: personalization stream ==");
        UsimPersoStreamTest.run();
    }
}
