import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

/** Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away. */
public final class C08 {
    /** A hex string split into AES blocks: 32 hex characters = 16 bytes. */
    static List<String> blocks(String line) {
        return IntStream.iterate(0, j -> j < line.length(), j -> j + 32)
            .mapToObj(j -> line.substring(j, Math.min(j + 32, line.length())))
            .toList();
    }

    public static Lib.Result solve() {
        var lines = Lib.readLines("data/8.txt");
        var perLine = new ArrayList<Map<String, Object>>();
        int win = 0, winRepeats = 0;
        for (int i = 0; i < lines.size(); i++) {
            var blocks = blocks(lines.get(i));
            int repeats = blocks.size() - new HashSet<>(blocks).size();
            perLine.add(Lib.obj("line", i + 1, "repeats", repeats));
            if (repeats > winRepeats) {
                win = i;
                winRepeats = repeats;
            }
        }
        return new Lib.Result(String.valueOf(win + 1), Lib.obj(
            "per_line", perLine,
            "winner", Lib.obj("line", win + 1, "blocks", blocks(lines.get(win)))));
    }
}
