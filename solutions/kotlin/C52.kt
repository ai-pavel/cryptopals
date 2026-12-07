/**
 * Challenge 52 — Iterated Hash Function Multicollisions.
 *
 * In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
 * each position can use either block of its pair. That makes concatenating two hashes far weaker
 * than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
 */
object C52 {
    const val F_BITS = 16
    const val G_BITS = 20
    const val F_INIT = 0x5EED
    const val G_INIT = 0xC0FFE

    fun solve(): Solution {
        MdHash.calls = 0
        val pairs = mutableListOf<Pair<Int, Int>>()
        val steps = mutableListOf<Map<String, Any?>>()
        var h = F_INIT
        var gStates = listOf(G_INIT) // g's state after every combination of the pairs so far
        var found: Triple<Int, Int, Int>? = null
        var fCalls = 0
        var gCalls = 0

        while (found == null) {
            // One more collision in the cheap hash f doubles the pool of colliding messages.
            var before = MdHash.calls
            val (a, b, next, tries) = MdHash.collide(h, h, F_BITS)
            fCalls += MdHash.calls - before
            pairs += a to b
            steps += mapOf("n" to pairs.size, "state" to h, "a" to a, "b" to b, "next" to next, "tries" to tries)
            h = next

            // Extend every message in the pool by either block and hash it with g.
            before = MdHash.calls
            gStates = gStates.flatMap { s -> listOf(a, b).map { MdHash.compress(s, MdHash.block(it), G_BITS) } }
            gCalls += MdHash.calls - before

            if (pairs.size >= G_BITS / 2) { // the pool is big enough for a birthday collision in g
                val first = HashMap<Int, Int>()
                for ((index, s) in gStates.withIndex()) {
                    first.putIfAbsent(s, index)?.let { found = Triple(it, index, s) }
                    if (found != null) break
                }
            }
        }

        val (i, j, gHash) = found!!
        val n = pairs.size
        /** Message number `index`: bit k (from the top) picks block a or b of pair k. */
        fun message(index: Int): ByteArray = pairs.withIndex().fold(ByteArray(0)) { acc, (k, pair) ->
            acc + MdHash.block(if ((index shr (n - 1 - k)) and 1 == 0) pair.first else pair.second)
        }

        return Solution("%04x%05x".format(h, gHash), mapOf(
            "f_bits" to F_BITS, "g_bits" to G_BITS,
            "steps" to steps,
            "pool" to (1 shl n),
            "f_calls" to fCalls, "g_calls" to gCalls,
            "naive_cost" to (1 shl (F_BITS + G_BITS) / 2),
            "pick_a" to i, "pick_b" to j,
            "message_a" to message(i).hex(), "message_b" to message(j).hex(),
            "f_hash" to h, "g_hash" to gHash,
            "differ" to !message(i).contentEquals(message(j)),
        ))
    }
}
