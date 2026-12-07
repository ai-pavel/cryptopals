/**
 * Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.
 *
 * The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
 * one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
 */
object C31 {
    const val FILE = "foo"
    const val DELAY_US = 50_000

    fun solve(): Solution {
        val server = Timing.Server(31, DELAY_US, FILE.toByteArray())
        val attack = Timing.attack(server, rounds = 1)
        val signature = attack.signature.hex()
        val ok = server.request(attack.signature).ok
        return Solution(signature, mapOf(
            "file" to FILE,
            "delay_us" to DELAY_US,
            "rounds" to 1,
            "steps" to attack.steps,
            "requests" to server.requests,
            "signature" to signature,
            "accepted" to ok,
            // What the same attack would cost against a real server that really sleeps.
            "real_time_s" to server.clockUs / 1_000_000,
        ))
    }
}
