/**
 * Challenge 22 — Crack an MT19937 seed.
 *
 * A generator seeded with the current time has only as many possible seeds as there were seconds
 * recently. We replay the clock backwards until the first output matches.
 * The waiting is simulated with a virtual clock, so the run is instant and reproducible.
 */
object C22 {
    const val START = 1_700_000_000 // virtual "now" at the beginning, Unix seconds

    class Observed(val output: Int, val now: Int, val seed: Int)

    /** Waits, seeds with the timestamp, waits again. Returns (first output, time now, secret seed). */
    fun routine(rng: Rng): Observed {
        val seed = START + rng.randint(40, 1000)
        val now = seed + rng.randint(40, 1000)
        return Observed(Mt19937(seed).next(), now, seed)
    }

    fun solve(): Solution {
        val seen = routine(Rng(22))

        var found: Int? = null
        val recent = mutableListOf<Map<String, Any?>>()
        for (t in seen.now downTo seen.now - 3599) {
            val value = Mt19937(t).next()
            recent += mapOf("t" to t, "out" to value.toUInt(), "match" to (value == seen.output))
            if (value == seen.output) {
                found = t
                break
            }
        }

        return Solution("$found", mapOf(
            "output" to seen.output.toUInt(),
            "now" to seen.now,
            "tried" to recent.size,
            "steps" to recent.takeLast(12), // the last candidates before the hit
            "seed" to found,
            "correct" to (found == seen.seed),
        ))
    }
}
