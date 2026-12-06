import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Challenge 52 — Iterated Hash Function Multicollisions.
 *
 * In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
 * each position can use either block of its pair. That makes concatenating two hashes far weaker
 * than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
 */
public final class C52 {
    static final int F_BITS = 16, G_BITS = 20;
    static final int F_INIT = 0x5EED, G_INIT = 0xC0FFE;

    /** Message number `index`: bit k (from the top) picks block a or b of pair k. */
    static byte[] message(List<int[]> pairs, int index) {
        var out = new ByteArrayOutputStream();
        int n = pairs.size();
        for (int k = 0; k < n; k++) out.writeBytes(MdHash.block(pairs.get(k)[(index >> (n - 1 - k)) & 1]));
        return out.toByteArray();
    }

    public static Lib.Result solve() {
        MdHash.calls = 0;
        var pairs = new ArrayList<int[]>();
        var steps = new ArrayList<Map<String, Object>>();
        int h = F_INIT;
        int[] gStates = {G_INIT}; // g's state after every combination of the pairs so far
        int[] found = null;
        int fCalls = 0, gCalls = 0;

        while (found == null) {
            // One more collision in the cheap hash f doubles the pool of colliding messages.
            int before = MdHash.calls;
            var hit = MdHash.collide(h, h, F_BITS);
            fCalls += MdHash.calls - before;
            pairs.add(new int[] {hit.a(), hit.b()});
            steps.add(Lib.obj("n", pairs.size(), "state", h, "a", hit.a(), "b", hit.b(), "next", hit.out(),
                "tries", hit.tries()));
            h = hit.out();

            // Extend every message in the pool by either block and hash it with g.
            before = MdHash.calls;
            var next = new int[gStates.length * 2];
            for (int s = 0; s < gStates.length; s++) {
                next[2 * s] = MdHash.compress(gStates[s], MdHash.block(hit.a()), G_BITS);
                next[2 * s + 1] = MdHash.compress(gStates[s], MdHash.block(hit.b()), G_BITS);
            }
            gStates = next;
            gCalls += MdHash.calls - before;

            if (pairs.size() >= G_BITS / 2) { // the pool is big enough for a birthday collision in g
                var first = new HashMap<Integer, Integer>();
                for (int index = 0; index < gStates.length && found == null; index++) {
                    var earlier = first.putIfAbsent(gStates[index], index);
                    if (earlier != null) found = new int[] {earlier, index, gStates[index]};
                }
            }
        }

        int i = found[0], j = found[1], gHash = found[2];
        byte[] messageA = message(pairs, i), messageB = message(pairs, j);
        return new Lib.Result(String.format("%04x%05x", h, gHash), Lib.obj(
            "f_bits", F_BITS, "g_bits", G_BITS,
            "steps", steps,
            "pool", 1 << pairs.size(),
            "f_calls", fCalls, "g_calls", gCalls,
            "naive_cost", 1 << ((F_BITS + G_BITS) / 2),
            "pick_a", i, "pick_b", j,
            "message_a", Lib.hex(messageA), "message_b", Lib.hex(messageB),
            "f_hash", h, "g_hash", gHash,
            "differ", !Arrays.equals(messageA, messageB)));
    }
}
