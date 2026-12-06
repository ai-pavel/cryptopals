import java.util.ArrayList;
import java.util.Map;

/** Challenge 4 — Detect single-character XOR: find the one encrypted line. */
public final class C04 {
    public static Lib.Result solve() {
        var lines = Lib.readLines("data/4.txt");
        var perLine = new ArrayList<Map<String, Object>>();
        int win = 0;
        Lib.Best winBest = null;
        for (int i = 0; i < lines.size(); i++) {
            var best = Lib.bestSingle(Lib.unhex(lines.get(i)));
            perLine.add(Lib.obj("line", i + 1, "key", best.key(), "score", best.score()));
            if (winBest == null || best.score() > winBest.score()) {
                win = i;
                winBest = best;
            }
        }
        int key = winBest.key();
        var plaintext = Lib.text(Lib.xorSingle(Lib.unhex(lines.get(win)), key));
        return new Lib.Result(plaintext, Lib.obj(
            "per_line", perLine,
            "winner", Lib.obj("line", win + 1, "key", key, "ciphertext", lines.get(win),
                "plaintext", plaintext)));
    }
}
