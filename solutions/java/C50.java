import java.util.Arrays;

/**
 * Challenge 50 — Hashing with CBC-MAC.
 *
 * With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
 * We write the new script, then add one "glue" block that steers the chain back into the state
 * the original script starts from, and append the original script after it.
 */
public final class C50 {
    static final byte[] KEY = Lib.bytes("YELLOW SUBMARINE");
    static final byte[] ORIGINAL = Lib.bytes("alert('MZA who was that?');\n");
    static final String TARGET = "296b8d7cb78a243dda4d0a61d33bbdd1";
    static final String PAYLOAD = "alert('Ayo, the Wu is back!');//";

    /** The last block of a CBC encryption with a zero IV: the chain's state after the data. */
    static byte[] lastBlock(byte[] data) {
        var out = Lib.cbcEncrypt(KEY, new byte[16], data);
        return Arrays.copyOfRange(out, out.length - 16, out.length);
    }

    static byte[] cbcMac(byte[] message) {
        return lastBlock(Lib.pkcs7Pad(message));
    }

    /** LF, CR and the lead byte of U+2028/U+2029 would end the comment. */
    static boolean breaksLine(byte[] block) {
        for (byte b : block) {
            if (b == 0x0A || b == 0x0D || b == (byte) 0xE2) return true;
        }
        return false;
    }

    public static Lib.Result solve() {
        // The glue block lands inside a // comment, so it must not contain a line break.
        // Vary a counter in the comment until it does not.
        int tries = 0;
        byte[] prefix, glue;
        do {
            prefix = Lib.bytes(PAYLOAD + String.format("%016d", tries)); // exactly three blocks
            var state = lastBlock(prefix);                               // CBC state after the new script
            glue = Lib.xorRepeat(state, ORIGINAL);
            tries++;
        } while (breaksLine(glue));
        var forged = Lib.concat(prefix, glue, Arrays.copyOfRange(ORIGINAL, 16, ORIGINAL.length));

        var mac = Lib.hex(cbcMac(forged));
        return new Lib.Result(mac, Lib.obj(
            "original", Lib.text(ORIGINAL),
            "original_mac", Lib.hex(cbcMac(ORIGINAL)),
            "target", TARGET,
            "tries", tries,
            "forged_blocks", Lib.hexBlocks(forged),
            "glue_block", prefix.length / 16,
            "forged_mac", mac,
            "match", mac.equals(TARGET)));
    }
}
