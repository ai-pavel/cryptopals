/** Challenge 21 — Implement the MT19937 Mersenne Twister RNG. */
object C21 {
    const val SEED = 5489              // the reference implementation's default seed
    const val KNOWN_FIRST = 3499211612u // its well-known first output

    fun solve(): Solution {
        val gen = Mt19937(SEED)
        val steps = (0 until 10).map { i ->
            val raw = gen.raw()
            mapOf("index" to i, "raw" to raw.toUInt(), "stages" to Mt19937.temperStages(raw).toUInts())
        }
        val first = Mt19937.temper(Mt19937(SEED).raw()).toUInt()
        return Solution("$first", mapOf(
            "seed" to SEED,
            "state_head" to Mt19937(SEED).state().copyOf(6).toUInts(), // right after seeding, before the first twist
            "steps" to steps,
            "known_first" to KNOWN_FIRST,
            "matches" to (first == KNOWN_FIRST),
        ))
    }
}
