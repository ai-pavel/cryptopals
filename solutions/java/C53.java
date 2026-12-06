import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;

/**
 * Challenge 53 — Kelsey and Schneier's Expandable Messages.
 *
 * A long message passes through many intermediate hash states. Hitting any one of them is far
 * easier than hitting the final hash. The length in the padding would give the trick away, so we
 * first build an "expandable message": a prefix that can be made any length without changing its hash.
 */
public final class C53 {
    static final int BITS = 16, INIT = 0x5EED, K = 8;

    /** One pair of the expandable message: a single block vs `extra` dummy blocks plus one block. */
    record Pair(int extra, int shortBlock, int longLast, int state, int tries) {}

    public static Lib.Result solve() {
        MdHash.calls = 0;
        var original = new Lib.Rng(53).bytes(16 << K); // 2^K blocks
        int target = MdHash.md(original, INIT, BITS);

        // 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
        var pairs = new ArrayList<Pair>();
        int h = INIT;
        var dummy = MdHash.block(0);
        for (int i = K - 1; i >= 0; i--) {
            int longStart = h;
            for (int d = 0; d < 1 << i; d++) longStart = MdHash.compress(longStart, dummy, BITS);
            var hit = MdHash.collide(h, longStart, BITS);
            pairs.add(new Pair(1 << i, hit.a(), hit.b(), hit.out(), hit.tries()));
            h = hit.out();
        }

        // 2. Every intermediate state of the original, by the number of blocks consumed.
        var where = new HashMap<Integer, Integer>();
        int s = INIT;
        for (int i = 0; i < 1 << K; i++) {
            s = MdHash.compress(s, Arrays.copyOfRange(original, 16 * i, 16 * i + 16), BITS);
            if (i + 1 > K) where.putIfAbsent(s, i + 1); // the prefix needs at least K blocks plus the bridge
        }

        // 3. A bridge block from the expandable message's end into one of those states.
        int t = 0;
        while (!where.containsKey(MdHash.compress(h, MdHash.block(t), BITS))) t++;
        int index = where.get(MdHash.compress(h, MdHash.block(t), BITS));

        // 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
        int extra = index - 1 - K;
        var prefix = new ByteArrayOutputStream();
        var chosen = new ArrayList<Boolean>();
        for (var p : pairs) {
            boolean takeLong = (extra & p.extra()) != 0;
            chosen.add(takeLong);
            for (int d = 0; takeLong && d < p.extra(); d++) prefix.writeBytes(dummy);
            prefix.writeBytes(MdHash.block(takeLong ? p.longLast() : p.shortBlock()));
        }
        var forged = Lib.concat(prefix.toByteArray(), MdHash.block(t),
            Arrays.copyOfRange(original, 16 * index, original.length));

        int forgedHash = MdHash.md(forged, INIT, BITS);
        return new Lib.Result(String.format("%04x", forgedHash), Lib.obj(
            "bits", BITS, "blocks", 1 << K,
            "pairs", pairs.stream().map(p -> Lib.obj("extra", p.extra(), "short", p.shortBlock(),
                "long_last", p.longLast(), "state", p.state(), "tries", p.tries())).toList(),
            "bridge", Lib.obj("block", t, "tries", t + 1, "index", index),
            "chosen", chosen,
            "prefix_blocks", prefix.size() / 16,
            "target", target, "forged_hash", forgedHash,
            "same_length", forged.length == original.length,
            "differ", !Arrays.equals(forged, original),
            "match", forgedHash == target,
            "calls", MdHash.calls,
            "brute_force_cost", 1 << BITS));
    }
}
