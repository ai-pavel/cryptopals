/**
 * A simulated server with a timing leak, shared by challenges 31 and 32.
 *
 * Instead of a real web server and real sleeping, the server reports how long the request "took" on
 * a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code is
 * the same as against a real server, but the run is instant and identical in every language.
 */
object Timing {
    const val BASE_US = 1000   // fixed cost of a request, microseconds
    const val JITTER_US = 2000 // network and scheduling noise: uniform 0..JITTER_US

    /** What the client sees: the HTTP status and how long the answer took. */
    data class Reply(val ok: Boolean, val elapsedUs: Int)

    /** The attack's result: the recovered signature and one trace step per byte. */
    class Attack(val signature: ByteArray, val steps: List<Map<String, Any?>>)

    class Server(seed: Int, private val delayUs: Int, file: ByteArray) {
        private val rng = Rng(seed)
        val expected = hmacSha1(rng.bytes(16), file) // the valid signature, never sent to the client
        var requests = 0
            private set
        var clockUs = 0L // total virtual time spent waiting for answers
            private set

        /** Answers one request. The comparison stops at the first wrong byte. */
        fun request(signature: ByteArray): Reply {
            requests++
            var elapsed = BASE_US + rng.randint(0, JITTER_US)
            var ok = true
            for (i in 0 until minOf(expected.size, signature.size)) {
                elapsed += delayUs // the "sleep" after each byte comparison
                if (expected[i] != signature[i]) {
                    ok = false
                    break
                }
            }
            clockUs += elapsed
            return Reply(ok, elapsed)
        }
    }

    /**
     * Recovers the signature byte by byte: the right byte makes the request slower.
     *
     * Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
     * says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
     */
    fun attack(server: Server, rounds: Int): Attack {
        val known = ByteArray(20)
        val steps = known.indices.map { pos ->
            var accepted = -1
            val totals = (0..255).map { guess ->
                known[pos] = guess.toByte()
                (1..rounds).sumOf {
                    val (ok, elapsed) = server.request(known)
                    if (ok && accepted < 0) accepted = guess
                    elapsed.toLong()
                }
            }
            // The slowest candidate; maxBy keeps the first maximum, so ties go to the smaller byte.
            val best = if (accepted >= 0) accepted else totals.indices.maxBy { totals[it] }
            val runnerUp = totals.filterIndexed { g, _ -> g != best }.max()
            known[pos] = best.toByte()
            mapOf("pos" to pos, "byte" to best, "total_us" to totals[best],
                "margin_us" to totals[best] - runnerUp, "totals" to totals)
        }
        return Attack(known, steps)
    }
}
