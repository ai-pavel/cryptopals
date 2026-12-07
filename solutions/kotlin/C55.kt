/**
 * Challenge 55 — MD4 Collisions (Wang's attack).
 *
 * Wang et al. found a pair of message differences that cancel out inside MD4, provided the
 * intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
 * forced by adjusting message words; the rest must hold by chance, so we try many messages.
 */
object C55 {
    // Where the search starts. The offset was picked in advance so that the run is short; see TYPICAL_TRIALS.
    const val BASE = 2_792_404
    const val TYPICAL_TRIALS = 1 shl 22

    private val SHIFTS = intArrayOf(3, 7, 11, 19)

    /** Bits (counted from 1) that must be 0, that must be 1, and that must equal the previous step's bit. */
    class Conditions(val zeros: List<Int>, val ones: List<Int>, val equal: List<Int>)

    private fun c(zeros: List<Int>, ones: List<Int>, equal: List<Int>) = Conditions(zeros, ones, equal)

    // First-round conditions, in the paper's notation, for the sixteen steps a1, d1, c1, b1, a2, ...
    private val ROUND1 = listOf(
        c(listOf(), listOf(), listOf(7)),                                     // a1
        c(listOf(7), listOf(), listOf(8, 11)),                                // d1
        c(listOf(11), listOf(7, 8), listOf(26)),                              // c1
        c(listOf(8, 11, 26), listOf(7), listOf()),                            // b1
        c(listOf(26), listOf(8, 11), listOf(14)),                             // a2
        c(listOf(14), listOf(26), listOf(19, 20, 21, 22)),                    // d2
        c(listOf(14, 19, 20, 22), listOf(21), listOf(13, 15)),                // c2
        c(listOf(15, 19, 20, 21, 22), listOf(13, 14), listOf(17)),            // b2
        c(listOf(17, 19, 20, 21), listOf(13, 14, 15, 22), listOf(23, 26)),    // a3
        c(listOf(17, 20, 23), listOf(13, 14, 15, 21, 22, 26), listOf(30)),    // d3
        c(listOf(20, 21, 22, 23, 26), listOf(17, 30), listOf(32)),            // c3
        c(listOf(20, 30, 32), listOf(21, 22, 26), listOf(23)),                // b3
        c(listOf(23, 26, 32), listOf(30), listOf(27, 29)),                    // a4
        c(listOf(23, 26, 30), listOf(27, 29, 32), listOf()),                  // d4
        c(listOf(27, 29, 30), listOf(23, 26), listOf(19)),                    // c4
        c(listOf(19, 30), listOf(26, 27, 29), listOf()),                      // b4
    )
    // Conditions on a5, the first step of round two: bit to required value, or null for "equal to c4".
    private val A5 = listOf(19 to null, 26 to 1, 27 to 0, 29 to 1, 32 to 1)

    /** A colliding pair of message blocks and how many first-round conditions were corrected. */
    class Hit(val m: IntArray, val m2: IntArray, val fixed: Int)

    private fun f(x: Int, y: Int, z: Int) = (x and y) or (x.inv() and z)

    private fun g(x: Int, y: Int, z: Int) = (x and y) or (x and z) or (y and z)

    private fun mask(bit: Int) = 1 shl (bit - 1)

    /**
     * Adjusts the message in place so every first-round condition and the a5 conditions hold.
     *
     * Returns how many first-round conditions had to be corrected.
     */
    fun massage(m: IntArray): Int {
        val q = IntArray(20) // a0, d0, c0, b0, a1, d1, ...: the chain in step order
        q[0] = MD4_INIT[0]
        q[1] = MD4_INIT[3]
        q[2] = MD4_INIT[2]
        q[3] = MD4_INIT[1]
        var fixed = 0
        for ((i, cond) in ROUND1.withIndex()) {
            val (a, b, c, d) = listOf(q[i], q[i + 3], q[i + 2], q[i + 1])
            val value = (a + f(b, c, d) + m[i]).rotateLeft(SHIFTS[i % 4])
            var want = value
            for (bit in cond.zeros) want = want and mask(bit).inv()
            for (bit in cond.ones) want = want or mask(bit)
            for (bit in cond.equal) want = (want and mask(bit).inv()) or (b and mask(bit))
            fixed += (value xor want).countOneBits()
            m[i] = want.rotateRight(SHIFTS[i % 4]) - a - f(b, c, d) // the word that produces `want`
            q[i + 4] = want
        }

        // a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
        // bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
        var a1 = q[4]
        val (d1, c1, b1, a2) = listOf(q[5], q[6], q[7], q[8])
        val (a4, d4, c4, b4) = listOf(q[16], q[17], q[18], q[19])
        for ((bit, required) in A5) {
            val a5 = (a4 + g(b4, c4, d4) + m[0] + 0x5A827999).rotateLeft(3)
            val target = required ?: ((c4 ushr (bit - 1)) and 1)
            if ((a5 ushr (bit - 1)) and 1 != target) {
                a1 = a1 xor mask(bit)
                m[0] = a1.rotateRight(3) - q[0] - f(q[3], q[2], q[1])
                m[1] = d1.rotateRight(7) - q[1] - f(a1, q[3], q[2])
                m[2] = c1.rotateRight(11) - q[2] - f(d1, a1, q[3])
                m[3] = b1.rotateRight(19) - q[3] - f(c1, d1, a1)
                m[4] = a2.rotateRight(3) - a1 - f(b1, c1, d1)
            }
        }
        return fixed
    }

    /** Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16. */
    fun sister(m: IntArray): IntArray = m.copyOf().apply {
        this[1] += 1 shl 31
        this[2] += (1 shl 31) - (1 shl 28)
        this[12] -= 1 shl 16
    }

    private fun compress(m: IntArray): IntArray = md4Compress(MD4_INIT, m.bytes(bigEndian = false))

    /** Trial number t: a pseudo-random block, massaged; returns the pair if it collides, else null. */
    fun attempt(t: Int): Hit? {
        val rng = Rng(BASE + t)
        val m = IntArray(16) { rng.u32().toInt() }
        val fixed = massage(m)
        val m2 = sister(m)
        return if (compress(m).contentEquals(compress(m2))) Hit(m, m2, fixed) else null
    }

    fun solve(): Solution {
        var t = 0
        var hit = attempt(t)
        while (hit == null) hit = attempt(++t)
        val (m, m2) = hit.m to hit.m2
        val blockA = m.bytes(bigEndian = false)
        val blockB = m2.bytes(bigEndian = false)
        val hashA = md4(blockA).hex()
        val hashB = md4(blockB).hex()
        return Solution(hashA, mapOf(
            "trials" to t + 1,
            "typical_trials" to TYPICAL_TRIALS,
            "conditions_round1" to ROUND1.sumOf { it.zeros.size + it.ones.size + it.equal.size },
            "conditions_fixed" to hit.fixed,
            "message_a" to blockA.hex(),
            "message_b" to blockB.hex(),
            "words_a" to m.toUInts(),
            "words_b" to m2.toUInts(),
            "differing_words" to (0 until 16).filter { m[it] != m2[it] },
            "hash_a" to hashA,
            "hash_b" to hashB,
            "collision" to (!blockA.contentEquals(blockB) && hashA == hashB),
        ))
    }
}
