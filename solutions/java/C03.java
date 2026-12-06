import java.util.ArrayList;
import java.util.Map;

/** Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text. */
public final class C03 {
    static final String INPUT =
        "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736";

    public static Lib.Result solve() {
        var ct = Lib.unhex(INPUT);
        var candidates = new ArrayList<Map<String, Object>>();
        int best = 0, bestScore = 0;
        for (int key = 0; key < 256; key++) {
            var text = Lib.xorSingle(ct, key);
            int score = Lib.score(text);
            candidates.add(Lib.obj("key", key, "score", score, "text_hex", Lib.hex(text)));
            if (key == 0 || score > bestScore) {
                best = key;
                bestScore = score;
            }
        }
        var plaintext = Lib.text(Lib.xorSingle(ct, best));
        return new Lib.Result(plaintext, Lib.obj(
            "ciphertext", INPUT,
            "candidates", candidates,
            "best_key", best,
            "plaintext", plaintext));
    }
}
