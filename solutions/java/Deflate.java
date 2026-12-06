import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

/**
 * A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.
 *
 * Every language's standard zlib produces slightly different output, so challenge 51 uses this
 * implementation instead: the compressed length is then the same everywhere.
 * Its output is a valid raw DEFLATE stream that any inflater can read.
 */
public final class Deflate {
    private Deflate() {}

    private static final int[] LENGTH_BASE = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
        163, 195, 227, 258,
    };
    private static final int[] LENGTH_EXTRA = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    };
    private static final int[] DIST_BASE = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
        3073, 4097, 6145, 8193, 12289, 16385, 24577,
    };
    private static final int[] DIST_EXTRA = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
    };

    private static final class BitWriter {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private int acc, n;

        /** Appends `count` bits, least significant first (how DEFLATE packs extra bits). */
        void bits(int value, int count) {
            acc |= value << n;
            n += count;
            for (; n >= 8; n -= 8, acc >>>= 8) out.write(acc & 0xff);
        }

        /** Appends a Huffman code, most significant bit first. */
        void code(int value, int count) {
            for (int i = count - 1; i >= 0; i--) bits((value >> i) & 1, 1);
        }

        byte[] finish() {
            if (n > 0) out.write(acc & 0xff);
            return out.toByteArray();
        }
    }

    /** A literal/length symbol in the fixed Huffman code. */
    private static void symbol(BitWriter w, int sym) {
        if (sym < 144) w.code(0x30 + sym, 8);
        else if (sym < 256) w.code(0x190 + sym - 144, 9);
        else if (sym < 280) w.code(sym - 256, 7);
        else w.code(0xC0 + sym - 280, 8);
    }

    private static int find(int[] base, int value) {
        int i = base.length - 1;
        while (base[i] > value) i--;
        return i;
    }

    /** The three bytes at position i as one number: the key of the match index. */
    private static int prefix(byte[] data, int i) {
        return (data[i] & 0xff) << 16 | (data[i + 1] & 0xff) << 8 | (data[i + 2] & 0xff);
    }

    public static byte[] compress(byte[] data) {
        var w = new BitWriter();
        w.bits(1, 1); // last block
        w.bits(1, 2); // fixed Huffman codes
        var seen = new HashMap<Integer, List<Integer>>(); // 3-byte sequence -> positions, oldest first
        int n = data.length;
        for (int i = 0, step; i < n; i += step) {
            int bestLen = 0, bestDist = 0;
            if (i + 3 <= n) {
                var candidates = seen.getOrDefault(prefix(data, i), List.of());
                for (int c = candidates.size() - 1; c >= 0; c--) { // nearest candidates first
                    int j = candidates.get(c), length = 3;
                    while (length < 258 && i + length < n && data[j + length] == data[i + length]) length++;
                    if (length > bestLen) { // a tie keeps the nearer match
                        bestLen = length;
                        bestDist = i - j;
                    }
                }
            }
            if (bestLen > 0) {
                int li = find(LENGTH_BASE, bestLen);
                symbol(w, 257 + li);
                w.bits(bestLen - LENGTH_BASE[li], LENGTH_EXTRA[li]);
                int di = find(DIST_BASE, bestDist);
                w.code(di, 5);
                w.bits(bestDist - DIST_BASE[di], DIST_EXTRA[di]);
                step = bestLen;
            } else {
                symbol(w, data[i] & 0xff);
                step = 1;
            }
            for (int k = i; k < i + step && k + 3 <= n; k++) { // index every position we pass
                seen.computeIfAbsent(prefix(data, k), key -> new ArrayList<>()).add(k);
            }
        }
        symbol(w, 256); // end of block
        return w.finish();
    }
}
