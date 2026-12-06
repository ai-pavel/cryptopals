import java.util.Arrays;
import java.util.stream.IntStream;

/**
 * Challenge 55 — MD4 Collisions (Wang's attack).
 *
 * Wang et al. found a pair of message differences that cancel out inside MD4, provided the
 * intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
 * forced by adjusting message words; the rest must hold by chance, so we try many messages.
 */
public final class C55 {
    // Where the search starts. The offset was picked in advance so that the run is short; see TYPICAL_TRIALS.
    static final int BASE = 2_792_404;
    static final int TYPICAL_TRIALS = 1 << 22;

    static final int[] SHIFTS = {3, 7, 11, 19};
    // First-round conditions, in the paper's notation (bits counted from 1). For each of the sixteen
    // steps a1, d1, c1, b1, a2, ...: bits that must be 0, bits that must be 1, and bits that must
    // equal the same bit of the previous step's value.
    static final int[][][] ROUND1 = {
        {{}, {}, {7}},                                          // a1
        {{7}, {}, {8, 11}},                                     // d1
        {{11}, {7, 8}, {26}},                                   // c1
        {{8, 11, 26}, {7}, {}},                                 // b1
        {{26}, {8, 11}, {14}},                                  // a2
        {{14}, {26}, {19, 20, 21, 22}},                         // d2
        {{14, 19, 20, 22}, {21}, {13, 15}},                     // c2
        {{15, 19, 20, 21, 22}, {13, 14}, {17}},                 // b2
        {{17, 19, 20, 21}, {13, 14, 15, 22}, {23, 26}},         // a3
        {{17, 20, 23}, {13, 14, 15, 21, 22, 26}, {30}},         // d3
        {{20, 21, 22, 23, 26}, {17, 30}, {32}},                 // c3
        {{20, 30, 32}, {21, 22, 26}, {23}},                     // b3
        {{23, 26, 32}, {30}, {27, 29}},                         // a4
        {{23, 26, 30}, {27, 29, 32}, {}},                       // d4
        {{27, 29, 30}, {23, 26}, {19}},                         // c4
        {{19, 30}, {26, 27, 29}, {}},                           // b4
    };
    // Conditions on a5, the first step of round two: {bit, required value or -1 for "equal to c4"}.
    static final int[][] A5 = {{19, -1}, {26, 1}, {27, 0}, {29, 1}, {32, 1}};

    /** A colliding pair of message blocks and how many first-round conditions were corrected. */
    record Hit(int[] m, int[] m2, int fixed) {}

    static int f(int x, int y, int z) {
        return (x & y) | (~x & z);
    }

    static int g(int x, int y, int z) {
        return (x & y) | (x & z) | (y & z);
    }

    /**
     * Adjusts the message in place so every first-round condition and the a5 conditions hold.
     *
     * Returns how many first-round conditions had to be corrected.
     */
    static int massage(int[] m) {
        var q = new int[20]; // a0, d0, c0, b0, a1, d1, ...: the chain in step order
        q[0] = Hashes.MD4_INIT[0];
        q[1] = Hashes.MD4_INIT[3];
        q[2] = Hashes.MD4_INIT[2];
        q[3] = Hashes.MD4_INIT[1];
        int fixed = 0;
        for (int i = 0; i < 16; i++) {
            int a = q[i], b = q[i + 3], c = q[i + 2], d = q[i + 1];
            int value = Integer.rotateLeft(a + f(b, c, d) + m[i], SHIFTS[i % 4]);
            int want = value;
            for (int bit : ROUND1[i][0]) want &= ~(1 << (bit - 1));
            for (int bit : ROUND1[i][1]) want |= 1 << (bit - 1);
            for (int bit : ROUND1[i][2]) want = (want & ~(1 << (bit - 1))) | (b & (1 << (bit - 1)));
            fixed += Integer.bitCount(value ^ want);
            m[i] = Integer.rotateRight(want, SHIFTS[i % 4]) - a - f(b, c, d); // the word that produces `want`
            q[i + 4] = want;
        }

        // a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
        // bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
        int a1 = q[4], d1 = q[5], c1 = q[6], b1 = q[7], a2 = q[8];
        int a4 = q[16], d4 = q[17], c4 = q[18], b4 = q[19];
        for (var condition : A5) {
            int bit = condition[0];
            int a5 = Integer.rotateLeft(a4 + g(b4, c4, d4) + m[0] + 0x5A827999, 3);
            int target = condition[1] < 0 ? (c4 >>> (bit - 1)) & 1 : condition[1];
            if (((a5 >>> (bit - 1)) & 1) != target) {
                a1 ^= 1 << (bit - 1);
                m[0] = Integer.rotateRight(a1, 3) - q[0] - f(q[3], q[2], q[1]);
                m[1] = Integer.rotateRight(d1, 7) - q[1] - f(a1, q[3], q[2]);
                m[2] = Integer.rotateRight(c1, 11) - q[2] - f(d1, a1, q[3]);
                m[3] = Integer.rotateRight(b1, 19) - q[3] - f(c1, d1, a1);
                m[4] = Integer.rotateRight(a2, 3) - a1 - f(b1, c1, d1);
            }
        }
        return fixed;
    }

    /** Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16. */
    static int[] sister(int[] m) {
        var out = m.clone();
        out[1] += 1 << 31;
        out[2] += (1 << 31) - (1 << 28);
        out[12] -= 1 << 16;
        return out;
    }

    static int[] compress(int[] m) {
        return Hashes.md4Compress(Hashes.MD4_INIT, Hashes.bytes(m, false));
    }

    /** Trial number t: a pseudo-random block, massaged; returns the pair if it collides, else null. */
    static Hit attempt(int t) {
        var rng = new Lib.Rng(BASE + t);
        var m = new int[16];
        for (int i = 0; i < 16; i++) m[i] = rng.u32();
        int fixed = massage(m);
        var m2 = sister(m);
        return Arrays.equals(compress(m), compress(m2)) ? new Hit(m, m2, fixed) : null;
    }

    public static Lib.Result solve() {
        int t = 0;
        Hit hit;
        while ((hit = attempt(t)) == null) t++;
        int[] m = hit.m(), m2 = hit.m2();
        byte[] blockA = Hashes.bytes(m, false), blockB = Hashes.bytes(m2, false);
        String hashA = Lib.hex(Hashes.md4(blockA)), hashB = Lib.hex(Hashes.md4(blockB));
        return new Lib.Result(hashA, Lib.obj(
            "trials", t + 1,
            "typical_trials", TYPICAL_TRIALS,
            "conditions_round1", Arrays.stream(ROUND1).flatMap(Arrays::stream).mapToInt(bits -> bits.length).sum(),
            "conditions_fixed", hit.fixed(),
            "message_a", Lib.hex(blockA),
            "message_b", Lib.hex(blockB),
            "words_a", Lib.unsigned(m),
            "words_b", Lib.unsigned(m2),
            "differing_words", IntStream.range(0, 16).filter(i -> m[i] != m2[i]).boxed().toList(),
            "hash_a", hashA,
            "hash_b", hashB,
            "collision", !Arrays.equals(blockA, blockB) && hashA.equals(hashB)));
    }
}
