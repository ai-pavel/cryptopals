import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Challenge 19 — Break fixed-nonce CTR mode using substitutions.
 *
 * Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
 * keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
 * Columns that only a few long lines reach have too little data — that is where guessing by hand
 * would have to take over.
 */
public final class C19 {
    /** Fills in the guessed keystream and returns one trace entry per column. */
    static List<Map<String, Object>> attack(
            List<byte[]> ciphertexts, byte[] trueKeystream, byte[] keystream) {
        var columns = new ArrayList<Map<String, Object>>();
        for (int col = 0; col < keystream.length; col++) {
            var column = new ByteArrayOutputStream();
            for (var c : ciphertexts) if (c.length > col) column.write(c[col]);
            int k = Lib.bestColumnKey(column.toByteArray(), col == 0);
            keystream[col] = (byte) k;
            columns.add(Lib.obj("col", col, "samples", column.size(), "key", k,
                "correct", k == (trueKeystream[col] & 0xff)));
        }
        return columns;
    }

    public static Lib.Result solve() {
        var key = new Lib.Rng(19).bytes(16);
        var plaintexts = Lib.readBase64Lines("data/19.txt");
        var ciphertexts = plaintexts.stream().map(p -> Lib.ctr(key, 0, p)).toList();
        int width = plaintexts.stream().mapToInt(p -> p.length).max().orElseThrow();
        var trueKeystream = Lib.ctr(key, 0, new byte[width]); // known only for scoring the result

        var keystream = new byte[width];
        var columns = attack(ciphertexts, trueKeystream, keystream);
        var recovered = ciphertexts.stream().map(c -> Lib.xorRepeat(c, keystream)).toList();
        int exactLines = 0;
        for (int i = 0; i < recovered.size(); i++) {
            if (Arrays.equals(recovered.get(i), plaintexts.get(i))) exactLines++;
        }
        return new Lib.Result(new String(recovered.get(0), StandardCharsets.ISO_8859_1), Lib.obj(
            "ciphertexts", ciphertexts.stream().map(Lib::hex).toList(),
            "columns", columns,
            "recovered", recovered.stream().map(Lib::hex).toList(),
            "correct_columns", (int) columns.stream().filter(c -> (Boolean) c.get("correct")).count(),
            "exact_lines", exactLines));
    }
}
