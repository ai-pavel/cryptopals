import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 20 — Break fixed-nonce CTR statistically.
 *
 * Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
 * key is the keystream, and now every column has a sample from every line.
 */
public final class C20 {
    public static Lib.Result solve() {
        var key = new Lib.Rng(20).bytes(16);
        var plaintexts = Lib.readBase64Lines("data/20.txt");
        var ciphertexts = plaintexts.stream().map(p -> Lib.ctr(key, 0, p)).toList();

        int width = ciphertexts.stream().mapToInt(c -> c.length).min().orElseThrow();
        var trueKeystream = Lib.ctr(key, 0, new byte[width]); // known only for scoring the result
        var keystream = new byte[width];
        var columns = new ArrayList<Map<String, Object>>();
        int correctColumns = 0;
        for (int col = 0; col < width; col++) {
            var column = new byte[ciphertexts.size()];
            for (int i = 0; i < column.length; i++) column[i] = ciphertexts.get(i)[col];
            int k = Lib.bestColumnKey(column, col == 0);
            keystream[col] = (byte) k;
            boolean correct = k == (trueKeystream[col] & 0xff);
            columns.add(Lib.obj("col", col, "key", k, "correct", correct));
            if (correct) correctColumns++;
        }

        // Zipping with the keystream cuts every line to the common width.
        var recovered = ciphertexts.stream()
            .map(c -> Lib.xorRepeat(Arrays.copyOf(c, width), keystream)).toList();
        return new Lib.Result(new String(recovered.get(0), StandardCharsets.ISO_8859_1), Lib.obj(
            "lines", ciphertexts.size(),
            "width", width,
            "longest", ciphertexts.stream().mapToInt(c -> c.length).max().orElseThrow(),
            "columns", columns,
            "recovered", recovered.stream().map(Lib::hex).toList(),
            "correct_columns", correctColumns));
    }
}
