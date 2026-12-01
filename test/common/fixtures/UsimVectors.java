package card42.test;

import card42.host.common.util.Hex;

/** Shared 3GPP TS 35.208 conformance vectors (all 20 sets). */
public final class UsimVectors {
    private UsimVectors() {
    }

    /** K, OP, RAND, SQN, AMF packed as the phase-0 probe expects (56 B). */
    public static byte[] input(String[] v) {
        return concat(v[0], v[4], v[1], v[2], v[3]);
    }

    /** OPC || MAC-A || MAC-S || RES || AK || CK || IK || AK(f5*) (84 B). */
    public static byte[] expected(String[] v) {
        return concat(v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12]);
    }

    private static byte[] concat(String... hex) {
        int length = 0;
        for (String h : hex) {
            length += h.length() / 2;
        }
        byte[] out = new byte[length];
        int p = 0;
        for (String h : hex) {
            byte[] b = Hex.parse(h);
            System.arraycopy(b, 0, out, p, b.length);
            p += b.length;
        }
        return out;
    }

    // TS 35.208 §4.3.1, test set 1.
    private static final String[] V01 = {
        "465b5ce8b199b49faa5f0a2ee238a6bc", // K
        "23553cbe9637a89d218ae64dae47bf35", // RAND
        "ff9bb4d0b607", // SQN
        "b9b9", // AMF
        "cdc202d5123e20f62b6d676ac72cb318", // OP
        "cd63cb71954a9f4e48a5994e37a02baf", // OPC
        "4a9ffac354dfafb3", // f1
        "01cfaf9ec4e871e9", // f1*
        "a54211d5e3ba50bf", // f2
        "aa689c648370", // f5
        "b40ba9a3c58b2a05bbf0d987b21bf8cb", // f3
        "f769bcd751044604127672711c6d3441", // f4
        "451e8beca43b", // f5*
    };
    // TS 35.208 §4.3.2, test set 2.
    private static final String[] V02 = {
        "465b5ce8b199b49faa5f0a2ee238a6bc", // K
        "23553cbe9637a89d218ae64dae47bf35", // RAND
        "ff9bb4d0b607", // SQN
        "b9b9", // AMF
        "cdc202d5123e20f62b6d676ac72cb318", // OP
        "cd63cb71954a9f4e48a5994e37a02baf", // OPC
        "4a9ffac354dfafb3", // f1
        "01cfaf9ec4e871e9", // f1*
        "a54211d5e3ba50bf", // f2
        "aa689c648370", // f5
        "b40ba9a3c58b2a05bbf0d987b21bf8cb", // f3
        "f769bcd751044604127672711c6d3441", // f4
        "451e8beca43b", // f5*
    };
    // TS 35.208 §4.3.3, test set 3.
    private static final String[] V03 = {
        "fec86ba6eb707ed08905757b1bb44b8f", // K
        "9f7c8d021accf4db213ccff0c7f71a6a", // RAND
        "9d0277595ffc", // SQN
        "725c", // AMF
        "dbc59adcb6f9a0ef735477b7fadf8374", // OP
        "1006020f0a478bf6b699f15c062e42b3", // OPC
        "9cabc3e99baf7281", // f1
        "95814ba2b3044324", // f1*
        "8011c48c0c214ed2", // f2
        "33484dc2136b", // f5
        "5dbdbb2954e8f3cde665b046179a5098", // f3
        "59a92d3b476a0443487055cf88b2307b", // f4
        "deacdd848cc6", // f5*
    };
    // TS 35.208 §4.3.4, test set 4.
    private static final String[] V04 = {
        "9e5944aea94b81165c82fbf9f32db751", // K
        "ce83dbc54ac0274a157c17f80d017bd6", // RAND
        "0b604a81eca8", // SQN
        "9e09", // AMF
        "223014c5806694c007ca1eeef57f004f", // OP
        "a64a507ae1a2a98bb88eb4210135dc87", // OPC
        "74a58220cba84c49", // f1
        "ac2cc74a96871837", // f1*
        "f365cd683cd92e96", // f2
        "f0b9c08ad02e", // f5
        "e203edb3971574f5a94b0d61b816345d", // f3
        "0c4524adeac041c4dd830d20854fc46b", // f4
        "6085a86c6f63", // f5*
    };
    // TS 35.208 §4.3.5, test set 5.
    private static final String[] V05 = {
        "4ab1deb05ca6ceb051fc98e77d026a84", // K
        "74b0cd6031a1c8339b2b6ce2b8c4a186", // RAND
        "e880a1b580b6", // SQN
        "9f07", // AMF
        "2d16c5cd1fdf6b22383584e3bef2a8d8", // OP
        "dcf07cbd51855290b92a07a9891e523e", // OPC
        "49e785dd12626ef2", // f1
        "9e85790336bb3fa2", // f1*
        "5860fc1bce351e7e", // f2
        "31e11a609118", // f5
        "7657766b373d1c2138f307e3de9242f9", // f3
        "1c42e960d89b8fa99f2744e0708ccb53", // f4
        "fe2555e54aa9", // f5*
    };
    // TS 35.208 §4.3.6, test set 6.
    private static final String[] V06 = {
        "6c38a116ac280c454f59332ee35c8c4f", // K
        "ee6466bc96202c5a557abbeff8babf63", // RAND
        "414b98222181", // SQN
        "4464", // AMF
        "1ba00a1a7c6700ac8c3ff3e96ad08725", // OP
        "3803ef5363b947c6aaa225e58fae3934", // OPC
        "078adfb488241a57", // f1
        "80246b8d0186bcf1", // f1*
        "16c8233f05a0ac28", // f2
        "45b0f69ab06c", // f5
        "3f8c7587fe8e4b233af676aede30ba3b", // f3
        "a7466cc1e6b2a1337d49d3b66e95d7b4", // f4
        "1f53cd2b1113", // f5*
    };
    // TS 35.208 §4.3.7, test set 7.
    private static final String[] V07 = {
        "2d609d4db0ac5bf0d2c0de267014de0d", // K
        "194aa756013896b74b4a2a3b0af4539e", // RAND
        "6bf69438c2e4", // SQN
        "5f67", // AMF
        "460a48385427aa39264aac8efc9e73e8", // OP
        "c35a0ab0bcbfc9252caff15f24efbde0", // OPC
        "bd07d3003b9e5cc3", // f1
        "bcb6c2fcad152250", // f1*
        "8c25a16cd918a1df", // f2
        "7e6455f34cf3", // f5
        "4cd0846020f8fa0731dd47cbdc6be411", // f3
        "88ab80a415f15c73711254a1d388f696", // f4
        "dc6dd01e8f15", // f5*
    };
    // TS 35.208 §4.3.8, test set 8.
    private static final String[] V08 = {
        "a530a7fe428fad1082c45eddfce13884", // K
        "3a4c2b3245c50eb5c71d08639395764d", // RAND
        "f63f5d768784", // SQN
        "b90e", // AMF
        "511c6c4e83e38c89b1c5d8dde62426fa", // OP
        "27953e49bc8af6dcc6e730eb80286be3", // OPC
        "53761fbd679b0bad", // f1
        "21adfd334a10e7ce", // f1*
        "a63241e1ffc3e5ab", // f2
        "88196c47986f", // f5
        "10f05bab75a99a5fbb98a9c287679c3b", // f3
        "f9ec0865eb32f22369cade40c59c3a44", // f4
        "c987a3d23115", // f5*
    };
    // TS 35.208 §4.3.9, test set 9.
    private static final String[] V09 = {
        "d9151cf04896e25830bf2e08267b8360", // K
        "f761e5e93d603feb730e27556cb8a2ca", // RAND
        "47ee0199820a", // SQN
        "9113", // AMF
        "75fc2233a44294ee8e6de25c4353d26b", // OP
        "c4c93effe8a08138c203d4c27ce4e3d9", // OPC
        "66cc4be44862af1f", // f1
        "7a4b8d7a8753f246", // f1*
        "4a90b2171ac83a76", // f2
        "82a0f5287a71", // f5
        "71236b7129f9b22ab77ea7a54c96da22", // f3
        "90527ebaa5588968db41727325a04d9e", // f4
        "527dbf41f35f", // f5*
    };
    // TS 35.208 §4.3.10, test set 10.
    private static final String[] V10 = {
        "a0e2971b6822e8d354a18cc235624ecb", // K
        "08eff828b13fdb562722c65c7f30a9b2", // RAND
        "db5c066481e0", // SQN
        "716b", // AMF
        "323792faca21fb4d5d6f13c145a9d2c1", // OP
        "82a26f22bba9e9488f949a10d98e9cc4", // OPC
        "9485fe24621cb9f6", // f1
        "bce325ce03e2e9b9", // f1*
        "4bc2212d8624910a", // f2
        "a2f858aa9e5d", // f5
        "08cef6d004ec61471a3c3cda048137fa", // f3
        "ed0318ca5deb9206272f6e8fa64ba411", // f4
        "74e76fbbec38", // f5*
    };
    // TS 35.208 §4.3.11, test set 11.
    private static final String[] V11 = {
        "0da6f7ba86d5eac8a19cf563ac58642d", // K
        "679ac4dbacd7d233ff9d6806f4149ce3", // RAND
        "6e2331d692ad", // SQN
        "224a", // AMF
        "4b9a26fa459e3acbff36f4015de3bdc1", // OP
        "0db1071f8767562ca43a0a64c41e8d08", // OPC
        "2831d7ae9088e492", // f1
        "9b2e16951135d523", // f1*
        "6fc30fee6d123523", // f2
        "4c539a26e1fa", // f5
        "69b1cae7c7429d975e245cacb05a517c", // f3
        "74f24e8c26df58e1b38d7dcd4f1b7fbd", // f4
        "07861e126928", // f5*
    };
    // TS 35.208 §4.3.12, test set 12.
    private static final String[] V12 = {
        "77b45843c88e58c10d202684515ed430", // K
        "4c47eb3076dc55fe5106cb2034b8cd78", // RAND
        "fe1a8731005d", // SQN
        "ad25", // AMF
        "bf3286c7a51409ce95724d503bfe6e70", // OP
        "d483afae562409a326b5bb0b20c4d762", // OPC
        "08332d7e9f484570", // f1
        "ed41b734489d5207", // f1*
        "aefa357beac2a87a", // f2
        "30ff25cdadf6", // f5
        "908c43f0569cb8f74bc971e706c36c5f", // f3
        "c251df0d888dd9329bcf46655b226e40", // f4
        "e84ed0d4677e", // f5*
    };
    // TS 35.208 §4.3.13, test set 13.
    private static final String[] V13 = {
        "729b17729270dd87ccdf1bfe29b4e9bb", // K
        "311c4c929744d675b720f3b7e9b1cbd0", // RAND
        "c85c4cf65916", // SQN
        "5bb2", // AMF
        "d04c9c35bd2262fa810d2924d036fd13", // OP
        "228c2f2f06ac3268a9e616ee16db4ba1", // OPC
        "ff794fe2f827ebf8", // f1
        "24fe4dc61e874b52", // f1*
        "98dbbd099b3b408d", // f2
        "5380d158cfe3", // f5
        "44c0f23c5493cfd241e48f197e1d1012", // f3
        "0c9fb81613884c2535dd0eabf3b440d8", // f4
        "87ac3b559fb6", // f5*
    };
    // TS 35.208 §4.3.14, test set 14.
    private static final String[] V14 = {
        "d32dd23e89dc662354ca12eb79dd32fa", // K
        "cf7d0ab1d94306950bf12018fbd46887", // RAND
        "484107e56a43", // SQN
        "b5e6", // AMF
        "fe75905b9da47d356236d0314e09c32e", // OP
        "d22a4b4180a5325708a5ff70d9f67ec7", // OPC
        "cf19d62b6a809866", // f1
        "5d269537e45e2ce6", // f1*
        "af4a411e1139f2c2", // f2
        "217af49272ad", // f5
        "5af86b80edb70df5292cc1121cbad50c", // f3
        "7f4d6ae7440e18789a8b75ad3f42f03a", // f4
        "900e101c677e", // f5*
    };
    // TS 35.208 §4.3.15, test set 15.
    private static final String[] V15 = {
        "af7c65e1927221de591187a2c5987a53", // K
        "1f0f8578464fd59b64bed2d09436b57a", // RAND
        "3d627b01418d", // SQN
        "84f6", // AMF
        "0c7acb8d95b7d4a31c5aca6d26345a88", // OP
        "a4cf5c8155c08a7eff418e5443b98e55", // OPC
        "c37cae7805642032", // f1
        "68cd09a452d8db7c", // f1*
        "7bffa5c2f41fbc05", // f2
        "837fd7b74419", // f5
        "3f8c3f3ccf7625bf77fc94bcfd22fd26", // f3
        "abcbae8fd46115e9961a55d0da5f2078", // f4
        "56e97a6090b1", // f5*
    };
    // TS 35.208 §4.3.16, test set 16.
    private static final String[] V16 = {
        "5bd7ecd3d3127a41d12539bed4e7cf71", // K
        "59b75f14251c75031d0bcbac1c2c04c7", // RAND
        "a298ae8929dc", // SQN
        "d056", // AMF
        "f967f76038b920a9cd25e10c08b49924", // OP
        "76089d3c0ff3efdc6e36721d4fceb747", // OPC
        "c3f25cd94309107e", // f1
        "b0c8ba343665afcc", // f1*
        "7e3f44c7591f6f45", // f2
        "5be11495525d", // f5
        "d42b2d615e49a03ac275a5aef97af892", // f3
        "0b3f8d024fe6bfafaa982b8f82e319c2", // f4
        "4d6a34a1e4eb", // f5*
    };
    // TS 35.208 §4.3.17, test set 17.
    private static final String[] V17 = {
        "6cd1c6ceb1e01e14f1b82316a90b7f3d", // K
        "f69b78f300a0568bce9f0cb93c4be4c9", // RAND
        "b4fce5feb059", // SQN
        "e4bb", // AMF
        "078bfca9564659ecd8851e84e6c59b48", // OP
        "a219dc37f1dc7d66738b5843c799f206", // OPC
        "69a90869c268cb7b", // f1
        "2e0fdcf9fd1cfa6a", // f1*
        "70f6bdb9ad21525f", // f2
        "1c408a858b3e", // f5
        "6edaf99e5bd9f85d5f36d91c1272fb4b", // f3
        "d61c853c280dd9c46f297baec386de17", // f4
        "aa4ae52daa30", // f5*
    };
    // TS 35.208 §4.3.18, test set 18.
    private static final String[] V18 = {
        "b73a90cbcf3afb622dba83c58a8415df", // K
        "b120f1c1a0102a2f507dd543de68281f", // RAND
        "f1e8a523a36d", // SQN
        "471b", // AMF
        "b672047e003bb952dca6cb8af0e5b779", // OP
        "df0c67868fa25f748b7044c6e7c245b8", // OPC
        "ebd70341bcd415b0", // f1
        "12359f5d82220c14", // f1*
        "479dd25c20792d63", // f2
        "aefdaa5ddd99", // f5
        "66195dbed0313274c5ca7766615fa25e", // f3
        "66bec707eb2afc476d7408a8f2927b36", // f4
        "12ec2b87fbb1", // f5*
    };
    // TS 35.208 §4.3.19, test set 19.
    private static final String[] V19 = {
        "5122250214c33e723a5dd523fc145fc0", // K
        "81e92b6c0ee0e12ebceba8d92a99dfa5", // RAND
        "16f3b3f70fc2", // SQN
        "c3ab", // AMF
        "c9e8763286b5b9ffbdf56e1297d0887b", // OP
        "981d464c7c52eb6e5036234984ad0bcf", // OPC
        "2a5c23d15ee351d5", // f1
        "62dae3853f3af9d2", // f1*
        "28d7b0f2a2ec3de5", // f2
        "ada15aeb7bb8", // f5
        "5349fbe098649f948f5d2e973a81c00f", // f3
        "9744871ad32bf9bbd1dd5ce54e3e2e5a", // f4
        "d461bc15475d", // f5*
    };
    // TS 35.208 §4.3.20, test set 20.
    private static final String[] V20 = {
        "90dca4eda45b53cf0f12d7c9c3bc6a89", // K
        "9fddc72092c6ad036b6e464789315b78", // RAND
        "20f813bd4141", // SQN
        "61df", // AMF
        "3ffcfe5b7b1111589920d3528e84e655", // OP
        "cb9cccc4b9258e6dca4760379fb82581", // OPC
        "09db94eab4f8149e", // f1
        "a29468aa9775b527", // f1*
        "a95100e2760952cd", // f2
        "83cfd54db913", // f5
        "b5f2da03883b69f96bf52e029ed9ac45", // f3
        "b4721368bc16ea67875c5598688bb0ef", // f4
        "4f2039392ddc", // f5*
    };
    public static final String[][] SETS = {
        V01, V02, V03, V04, V05, V06, V07, V08, V09, V10,
        V11, V12, V13, V14, V15, V16, V17, V18, V19, V20
    };

}
