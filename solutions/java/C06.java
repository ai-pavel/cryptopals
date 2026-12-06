import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 6 — Break repeating-key XOR (Vigenère).
 *
 * 1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
 * 2. Each column is a single-byte XOR and is broken as in challenge 3.
 */
public final class C06 {
    /** Average Hamming distance per byte, multiplied by 1000 (an integer). */
    static int keysizeDistance(byte[] ct, int size) {
        int blocks = ct.length / size;
        int total = 0;
        for (int i = 0; i < blocks - 1; i++) {
            total += Lib.hamming(
                Arrays.copyOfRange(ct, i * size, (i + 1) * size),
                Arrays.copyOfRange(ct, (i + 1) * size, (i + 2) * size));
        }
        return total * 1000 / ((blocks - 1) * size);
    }

    /** Every size-th byte, starting at pos. */
    static byte[] column(byte[] ct, int pos, int size) {
        var out = new byte[(ct.length - pos + size - 1) / size];
        for (int i = 0; i < out.length; i++) out[i] = ct[pos + i * size];
        return out;
    }

    public static Lib.Result solve() {
        var ct = Lib.readBase64("data/6.txt");

        var keysizes = new ArrayList<Map<String, Object>>();
        int size = 0, minDistance = Integer.MAX_VALUE;
        for (int s = 2; s <= 40; s++) {
            int distance = keysizeDistance(ct, s);
            keysizes.add(Lib.obj("size", s, "distance", distance));
            if (distance < minDistance) { // on a tie the smaller size stays
                size = s;
                minDistance = distance;
            }
        }

        var keyBytes = new ArrayList<Map<String, Object>>();
        var key = new byte[size];
        for (int pos = 0; pos < size; pos++) {
            var best = Lib.bestSingle(column(ct, pos, size));
            keyBytes.add(Lib.obj("pos", pos, "key", best.key(), "score", best.score()));
            key[pos] = (byte) best.key();
        }
        var plaintext = Lib.text(Lib.xorRepeat(ct, key));

        return new Lib.Result(Lib.text(key), Lib.obj(
            "hamming_test", Lib.hamming(Lib.bytes("this is a test"), Lib.bytes("wokka wokka!!!")),
            "ciphertext", Lib.hex(ct),
            "keysizes", keysizes,
            "keysize", size,
            "key_bytes", keyBytes,
            "key", Lib.text(key),
            "plaintext", plaintext));
    }
}
