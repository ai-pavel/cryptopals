import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Challenge 27 — Recover the key from CBC with IV=Key.
 *
 * If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
 * P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
 */
public final class C27 {
    private static final byte[] KEY = new Lib.Rng(27).bytes(16);
    static final String MESSAGE = "comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon";

    /** The receiver's error; it carries the decrypted bytes, as real systems often do. */
    static final class NotAscii extends RuntimeException {
        private static final long serialVersionUID = 1L;
        final byte[] plain;

        NotAscii(byte[] plain) {
            this.plain = plain;
        }
    }

    static void receive(byte[] ct) {
        var plain = Lib.cbcDecrypt(KEY, KEY, ct); // the bug: the key doubles as the IV
        for (byte b : plain) {
            if (b < 0) throw new NotAscii(plain); // a signed byte below zero is a value above 127
        }
    }

    public static Lib.Result solve() {
        var ct = Lib.cbcEncrypt(KEY, KEY, Lib.pkcs7Pad(Lib.bytes(MESSAGE)));
        var c = Lib.blocks(ct);
        var forged = Lib.concat(c.get(0), new byte[16], c.get(0), Arrays.copyOfRange(ct, 48, ct.length));

        var leaked = new byte[0];
        try {
            receive(forged);
        } catch (NotAscii e) {
            leaked = e.plain;
        }
        var p = Lib.blocks(leaked);
        var key = Lib.xorRepeat(p.get(0), p.get(2));

        var decrypted = Arrays.copyOf(Lib.cbcDecrypt(key, key, ct), MESSAGE.length());
        return new Lib.Result(Lib.hex(key), Lib.obj(
            "cipher", Lib.hexBlocks(ct),
            "forged", Lib.hexBlocks(forged),
            "error_plain", Lib.hexBlocks(leaked),
            "key", Lib.hex(key),
            "correct", Arrays.equals(key, KEY),
            "decrypted_with_key", new String(decrypted, StandardCharsets.ISO_8859_1)));
    }
}
