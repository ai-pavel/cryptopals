import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/** Challenge 18 — Implement CTR, the stream cipher mode. */
public final class C18 {
    static final String KEY = "YELLOW SUBMARINE";
    static final byte[] CIPHERTEXT = Base64.getDecoder().decode(
        "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==");

    public static Lib.Result solve() {
        var key = Lib.bytes(KEY);
        var steps = new ArrayList<Map<String, Object>>();
        var plain = new byte[0];
        var blocks = Lib.blocks(CIPHERTEXT);
        for (int i = 0; i < blocks.size(); i++) {
            var block = blocks.get(i);
            var counter = Lib.counterBlock(0, i); // nonce || block number
            var stream = Arrays.copyOf(Lib.ecbEncrypt(key, counter), block.length);
            var pt = Lib.xorRepeat(block, stream);
            steps.add(Lib.obj("counter", Lib.hex(counter), "keystream", Lib.hex(stream),
                "ct", Lib.hex(block), "pt", Lib.hex(pt)));
            plain = Lib.concat(plain, pt);
        }
        var text = Lib.text(plain);
        return new Lib.Result(text, Lib.obj(
            "key", KEY,
            "nonce", 0,
            "steps", steps,
            "plaintext", text,
            // the library-style helper agrees
            "roundtrip", Arrays.equals(Lib.ctr(key, 0, Lib.bytes(text)), CIPHERTEXT)));
    }
}
