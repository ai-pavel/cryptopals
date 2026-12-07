/**
 * Challenge 53 — Kelsey and Schneier's Expandable Messages.
 *
 * A long message passes through many intermediate hash states. Hitting any one of them is far
 * easier than hitting the final hash. The length in the padding would give the trick away, so we
 * first build an "expandable message": a prefix that can be made any length without changing its hash.
 */
object C53 {
    const val BITS = 16
    const val INIT = 0x5EED
    const val K = 8

    /** One pair of the expandable message: a single block vs `extra` dummy blocks plus one block. */
    class Piece(val extra: Int, val short: Int, val longLast: Int, val state: Int, val tries: Int)

    fun solve(): Solution {
        MdHash.calls = 0
        val original = Rng(53).bytes(16 shl K) // 2^K blocks
        val target = MdHash.md(original, INIT, BITS)

        // 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
        val pairs = mutableListOf<Piece>()
        var h = INIT
        val dummy = MdHash.block(0)
        for (i in K - 1 downTo 0) {
            val longStart = (0 until (1 shl i)).fold(h) { s, _ -> MdHash.compress(s, dummy, BITS) }
            val (a, b, next, tries) = MdHash.collide(h, longStart, BITS)
            pairs += Piece(1 shl i, a, b, next, tries)
            h = next
        }

        // 2. Every intermediate state of the original, by the number of blocks consumed.
        val where = HashMap<Int, Int>()
        var s = INIT
        for ((i, block) in original.blocks().withIndex()) {
            s = MdHash.compress(s, block, BITS)
            if (i + 1 > K) where.putIfAbsent(s, i + 1) // the prefix needs at least K blocks plus the bridge
        }

        // 3. A bridge block from the expandable message's end into one of those states.
        var t = 0
        while (MdHash.compress(h, MdHash.block(t), BITS) !in where) t++
        val index = where.getValue(MdHash.compress(h, MdHash.block(t), BITS))

        // 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
        val extra = index - 1 - K
        val chosen = pairs.map { extra and it.extra != 0 }
        val prefix = pairs.zip(chosen).fold(ByteArray(0)) { acc, (p, takeLong) ->
            acc + if (takeLong) dummy.repeat(p.extra) + MdHash.block(p.longLast) else MdHash.block(p.short)
        }
        val forged = prefix + MdHash.block(t) + original.copyOfRange(16 * index, original.size)

        val forgedHash = MdHash.md(forged, INIT, BITS)
        return Solution("%04x".format(forgedHash), mapOf(
            "bits" to BITS, "blocks" to (1 shl K),
            "pairs" to pairs.map {
                mapOf("extra" to it.extra, "short" to it.short, "long_last" to it.longLast, "state" to it.state, "tries" to it.tries)
            },
            "bridge" to mapOf("block" to t, "tries" to t + 1, "index" to index),
            "chosen" to chosen,
            "prefix_blocks" to prefix.size / 16,
            "target" to target, "forged_hash" to forgedHash,
            "same_length" to (forged.size == original.size),
            "differ" to !forged.contentEquals(original),
            "match" to (forgedHash == target),
            "calls" to MdHash.calls,
            "brute_force_cost" to (1 shl BITS),
        ))
    }

    private fun ByteArray.repeat(n: Int): ByteArray = ByteArray(size * n) { this[it % size] }
}
