/**
 * Challenge 23 — Clone an MT19937 RNG from its output.
 *
 * Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
 * and from then on our copy produces the same numbers as the original.
 */
object C23 {
    const val PREDICT = 1000

    fun solve(): Solution {
        val victim = Mt19937(Rng(23).u32().toInt())
        val outputs = IntArray(Mt19937.N) { victim.next() }

        val clone = Mt19937.fromState(outputs.map(Mt19937::untemper).toIntArray())
        val pairs = List(PREDICT) { victim.next() to clone.next() }
        val hits = pairs.count { (real, ours) -> real == ours }

        val steps = (0 until 8).map { i ->
            mapOf("index" to i, "out" to outputs[i].toUInt(), "stages" to Mt19937.untemperStages(outputs[i]).toUInts())
        }
        return Solution("$hits/$PREDICT", mapOf(
            "observed" to Mt19937.N,
            "steps" to steps,
            "sample" to pairs.take(8).map { (real, ours) -> mapOf("real" to real.toUInt(), "predicted" to ours.toUInt()) },
            "hits" to hits,
            "predict" to PREDICT,
        ))
    }
}
