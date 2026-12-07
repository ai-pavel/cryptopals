import java.math.BigInteger

/**
 * Challenge 45 — DSA parameter tampering.
 *
 * If an attacker may choose the generator g, signatures stop meaning anything:
 * g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
 * g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
 */
object C45 {
    private val MESSAGES = listOf("Hello, world", "Goodbye, world")

    /** The verdict for every message, in order. */
    fun accepts(verifier: (BigInteger) -> Boolean): List<Boolean> = MESSAGES.map { verifier(Dsa.digest(it.toByteArray())) }

    fun solve(): Solution {
        val rng = Rng(45)
        val qMinus1 = Dsa.Q - BigInteger.ONE
        val x = BigInteger.ONE + randBelow(rng, qMinus1)
        val k = BigInteger.ONE + randBelow(rng, qMinus1)

        // g = 0: the public key and every r collapse to 0.
        val g0 = BigInteger.ZERO
        val y0 = g0.modPow(x, Dsa.P)
        val sig0 = Dsa.sign(x, Dsa.digest(MESSAGES[0].toByteArray()), k, g0, strict = false)
        val zeroAccepts = accepts { Dsa.verify(y0, it, sig0, g0, strict = false) }
        val zero = mapOf("y" to hexnum(y0), "r" to hexnum(sig0.r), "s" to hexnum(sig0.s),
            "accepts" to zeroAccepts,
            "strict_accepts" to accepts { Dsa.verify(y0, it, sig0, g0, strict = true) })

        // g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
        val g1 = Dsa.P + BigInteger.ONE
        val y1 = g1.modPow(x, Dsa.P)
        val z = BigInteger.ONE + randBelow(rng, qMinus1)
        val r1 = y1.modPow(z, Dsa.P).mod(Dsa.Q)
        val sig1 = Dsa.Signature(r1, (r1 * invmod(z, Dsa.Q)).mod(Dsa.Q))
        val oneAccepts = accepts { Dsa.verify(y1, it, sig1, g1) }
        val one = mapOf("y" to hexnum(y1), "z" to hexnum(z), "r" to hexnum(sig1.r), "s" to hexnum(sig1.s),
            "accepts" to oneAccepts)

        val forged = (zeroAccepts + oneAccepts).count { it }
        return Solution("$forged/4", mapOf("messages" to MESSAGES, "g_zero" to zero, "g_p_plus_1" to one))
    }
}
