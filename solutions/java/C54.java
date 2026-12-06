import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Challenge 54 — Kelsey and Kohno's Nostradamus Attack.
 *
 * Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
 * funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
 * final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
 */
public final class C54 {
    static final int BITS = 16, INIT = 0x5EED, K = 5;
    static final int MESSAGE_BLOCKS = 4;
    static final String RESULT = "Final score: Boston 5, New York 3. I knew it all along.";

    public static Lib.Result solve() {
        MdHash.calls = 0;
        var rng = new Lib.Rng(54);

        // 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
        var leaves = new ArrayList<Integer>();
        while (leaves.size() < 1 << K) {
            int s = rng.randint(0, (1 << BITS) - 1);
            if (!leaves.contains(s)) leaves.add(s);
        }
        var levels = new ArrayList<List<Map<String, Object>>>();
        List<Integer> states = leaves;
        while (states.size() > 1) {
            var nodes = new ArrayList<Map<String, Object>>();
            var next = new ArrayList<Integer>();
            for (int j = 0; j < states.size(); j += 2) {
                var hit = MdHash.collide(states.get(j), states.get(j + 1), BITS);
                nodes.add(Lib.obj("state", states.get(j), "block", hit.a()));
                nodes.add(Lib.obj("state", states.get(j + 1), "block", hit.b()));
                next.add(hit.out());
            }
            levels.add(nodes);
            states = next;
        }
        int root = states.get(0);
        int totalLen = 16 * (MESSAGE_BLOCKS + 1 + K); // message + glue block + K blocks down the funnel
        int commitment = MdHash.finish(root, totalLen, BITS);
        int buildCalls = MdHash.calls;

        // 2. After the event: write the real result, then find a glue block into any leaf.
        var message = RESULT + " ".repeat(16 * MESSAGE_BLOCKS - RESULT.length());
        int h = MdHash.absorb(INIT, Lib.bytes(message), BITS);
        int t = 0;
        while (!leaves.contains(MdHash.compress(h, MdHash.block(t), BITS))) t++;
        int leaf = leaves.indexOf(MdHash.compress(h, MdHash.block(t), BITS));

        // 3. Follow the funnel from that leaf to the root.
        var forgedOut = new ByteArrayOutputStream();
        forgedOut.writeBytes(Lib.bytes(message));
        forgedOut.writeBytes(MdHash.block(t));
        var path = new ArrayList<Integer>();
        int pos = leaf;
        for (var nodes : levels) {
            forgedOut.writeBytes(MdHash.block((Integer) nodes.get(pos).get("block")));
            path.add(pos);
            pos /= 2;
        }
        var forged = forgedOut.toByteArray();

        int end = MdHash.md(forged, INIT, BITS);
        return new Lib.Result(String.format("%04x", commitment), Lib.obj(
            "bits", BITS, "k", K,
            "levels", levels,
            "root", root,
            "commitment", commitment,
            "build_calls", buildCalls,
            "message", message,
            "glue", Lib.obj("block", t, "tries", t + 1, "leaf", leaf),
            "path", path,
            "forged_blocks", forged.length / 16,
            "final", end,
            "match", end == commitment && forged.length == totalLen,
            "expected_glue_cost", 1 << (BITS - K)));
    }
}
