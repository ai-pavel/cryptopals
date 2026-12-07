/**
 * Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.
 *
 * With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
 * not enough. Repeating each measurement and comparing the totals averages the noise away.
 */
object C32 {
    const val FILE = "foo"
    const val DELAY_US = 500
    const val ROUNDS = 80

    fun solve(): Solution {
        // First show that the challenge 31 method (a single measurement) now fails.
        val naiveServer = Timing.Server(32, DELAY_US, FILE.toByteArray())
        val naive = Timing.attack(naiveServer, rounds = 1).signature
        val naiveOk = naiveServer.request(naive).ok
        val naivePrefix = naive.zip(naiveServer.expected).takeWhile { (a, b) -> a == b }.size

        val server = Timing.Server(32, DELAY_US, FILE.toByteArray())
        val attack = Timing.attack(server, ROUNDS)
        val signature = attack.signature.hex()
        val ok = server.request(attack.signature).ok
        return Solution(signature, mapOf(
            "file" to FILE,
            "delay_us" to DELAY_US,
            "jitter_us" to Timing.JITTER_US,
            "naive" to mapOf("rounds" to 1, "accepted" to naiveOk, "correct_bytes" to naivePrefix),
            "rounds" to ROUNDS,
            "steps" to attack.steps,
            "requests" to server.requests,
            "real_time_s" to server.clockUs / 1_000_000,
            "signature" to signature,
            "accepted" to ok,
        ))
    }
}
