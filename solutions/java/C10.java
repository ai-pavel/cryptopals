import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/** Challenge 10 — Implement CBC mode on top of the single-block AES primitive. */
public final class C10 {
    static final String KEY = "YELLOW SUBMARINE";
    static final byte[] IV = new byte[16];

    public static Lib.Result solve() {
        var key = Lib.bytes(KEY);
        var ct = Lib.readBase64("data/10.txt");

        var steps = new ArrayList<Map<String, Object>>();
        var padded = new byte[ct.length];
        var prev = IV;
        for (int i = 0; i < ct.length; i += 16) {
            var block = Arrays.copyOfRange(ct, i, i + 16);
            var dec = Lib.ecbDecrypt(key, block); // AES^-1 of the ciphertext block
            var pt = Lib.xorRepeat(dec, prev);    // XOR with the previous ciphertext block
            steps.add(Lib.obj("ct", Lib.hex(block), "dec", Lib.hex(dec),
                "prev", Lib.hex(prev), "pt", Lib.hex(pt)));
            System.arraycopy(pt, 0, padded, i, 16);
            prev = block;
        }
        var plaintext = Lib.text(Lib.pkcs7Unpad(padded));

        return new Lib.Result(plaintext.split("\n", 2)[0], Lib.obj(
            "key", KEY,
            "iv", Lib.hex(IV),
            "steps", steps,
            "plaintext", plaintext,
            // encrypting again gives the file back
            "roundtrip", Arrays.equals(Lib.cbcEncrypt(key, IV, padded), ct)));
    }
}
