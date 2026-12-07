/**
 * Challenge 54 — Kelsey and Kohno's Nostradamus Attack.
 *
 * Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
 * funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
 * final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
 */
object C54 {
    const val BITS = 16
    const val INIT = 0x5EED
    const val K = 5
    const val MESSAGE_BLOCKS = 4
    const val RESULT = "Final score: Boston 5, New York 3. I knew it all along."

    fun solve(): Solution {
        MdHash.calls = 0
        val rng = Rng(54)

        // 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
        val leaves = mutableListOf<Int>()
        while (leaves.size < 1 shl K) {
            val s = rng.randint(0, (1 shl BITS) - 1)
            if (s !in leaves) leaves += s
        }
        val levels = mutableListOf<List<Map<String, Int>>>()
        var states: List<Int> = leaves
        while (states.size > 1) {
            val nodes = mutableListOf<Map<String, Int>>()
            states = states.chunked(2) { (left, right) ->
                val (a, b, out) = MdHash.collide(left, right, BITS)
                nodes += mapOf("state" to left, "block" to a)
                nodes += mapOf("state" to right, "block" to b)
                out
            }
            levels += nodes
        }
        val root = states[0]
        val totalLen = 16 * (MESSAGE_BLOCKS + 1 + K) // message + glue block + K blocks down the funnel
        val commitment = MdHash.finish(root, totalLen, BITS)
        val buildCalls = MdHash.calls

        // 2. After the event: write the real result, then find a glue block into any leaf.
        val message = RESULT.padEnd(16 * MESSAGE_BLOCKS)
        val h = MdHash.absorb(INIT, message.toByteArray(), BITS)
        val leafIndex = leaves.withIndex().associate { (i, s) -> s to i }
        var t = 0
        while (MdHash.compress(h, MdHash.block(t), BITS) !in leafIndex) t++
        val leaf = leafIndex.getValue(MdHash.compress(h, MdHash.block(t), BITS))

        // 3. Follow the funnel from that leaf to the root.
        val path = levels.indices.map { leaf shr it }
        val suffix = levels.zip(path).fold(ByteArray(0)) { acc, (nodes, pos) -> acc + MdHash.block(nodes[pos].getValue("block")) }
        val forged = message.toByteArray() + MdHash.block(t) + suffix

        val final = MdHash.md(forged, INIT, BITS)
        return Solution("%04x".format(commitment), mapOf(
            "bits" to BITS, "k" to K,
            "levels" to levels,
            "root" to root,
            "commitment" to commitment,
            "build_calls" to buildCalls,
            "message" to message,
            "glue" to mapOf("block" to t, "tries" to t + 1, "leaf" to leaf),
            "path" to path,
            "forged_blocks" to forged.size / 16,
            "final" to final,
            "match" to (final == commitment && forged.size == totalLen),
            "expected_glue_cost" to (1 shl (BITS - K)),
        ))
    }
}
