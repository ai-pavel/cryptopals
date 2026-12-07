import java.math.BigInteger

/**
 * Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.
 *
 * If the attacker controls g, the shared secret collapses to a value the attacker can name:
 * g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
 */
object C35 {
    const val MESSAGE = "Ice ice baby, too cold"

    fun run(rng: Rng, name: String, g: BigInteger): Map<String, Any?> {
        val p = NIST_P
        val alice = Dh.Party(rng)
        val bob = Dh.Party(rng)
        // The attacker rewrites g during the negotiation, so both sides accept the bad group.
        val bigA = alice.keygen(p, g)
        val bigB = bob.keygen(p, g)
        alice.finish(bigB)
        bob.finish(bigA)
        val packet = Dh.seal(rng, alice.s, MESSAGE.toByteArray())

        // What the attacker deduces from g and the public values alone.
        val last = p - BigInteger.ONE
        val guess = when (name) {
            "1" -> BigInteger.ONE
            "p" -> BigInteger.ZERO
            // g = p - 1: every power is 1 or p - 1; s = p - 1 only if both exponents are odd
            else -> if (bigA == last && bigB == last) last else BigInteger.ONE
        }

        return mapOf("g" to name, "A" to hexnum(bigA), "B" to hexnum(bigB), "s_guess" to hexnum(guess),
            "s_correct" to (guess == alice.s && guess == bob.s),
            "attacker_reads" to Dh.openSealed(guess, packet).decodeToString())
    }

    fun solve(): Solution {
        val rng = Rng(35)
        val p = NIST_P
        val cases = listOf(run(rng, "1", BigInteger.ONE), run(rng, "p", p), run(rng, "p-1", p - BigInteger.ONE))
        val broken = cases.count { it["s_correct"] == true && it["attacker_reads"] == MESSAGE }
        return Solution("$broken/${cases.size}", mapOf("message" to MESSAGE, "cases" to cases))
    }
}
