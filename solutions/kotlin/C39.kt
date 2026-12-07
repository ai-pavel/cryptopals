import java.math.BigInteger

/**
 * Challenge 39 — Implement RSA.
 *
 * Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
 * decryption are a single modular exponentiation each.
 */
object C39 {
    const val MESSAGE = "RSA is just modular exponentiation"

    /** The rows of extended Euclid, for the visualization. */
    fun egcdSteps(x: Int, y: Int): List<Map<String, Int>> = buildList {
        var (a, b) = x to y
        var (x0, x1) = 1 to 0
        while (b != 0) {
            val q = a / b
            add(mapOf("a" to a, "b" to b, "q" to q, "x" to x0))
            a = b.also { b = a - q * b }
            x0 = x1.also { x1 = x0 - q * x1 }
        }
        add(mapOf("a" to a, "b" to 0, "q" to 0, "x" to x0))
    }

    fun invmod(a: Int, m: Int): Int = invmod(a.toBigInteger(), m.toBigInteger()).intValueExact()

    fun modPow(base: Int, exponent: Int, modulus: Int): Int =
        base.toBigInteger().modPow(exponent.toBigInteger(), modulus.toBigInteger()).intValueExact()

    fun solve(): Solution {
        // A toy key from a prime table, small enough to follow by hand.
        val (p, q, e) = Triple(71, 89, 3)
        val n = p * q
        val et = (p - 1) * (q - 1)
        val d = invmod(e, et)
        val toyC = modPow(42, e, n)
        val small = mapOf("p" to p, "q" to q, "n" to n, "et" to et, "e" to e, "d" to d, "m" to 42,
            "c" to toyC, "back" to modPow(toyC, d, n))

        // A real-sized key: two 256-bit primes.
        val key = rsaKeygen(Rng(39))
        val m = fromBytes(MESSAGE.toByteArray())
        val c = m.modPow(key.e, key.n)
        val back = toBytes(c.modPow(key.d, key.n)).decodeToString()

        return Solution(back, mapOf(
            "invmod_check" to mapOf("a" to 17, "m" to 3120, "result" to invmod(17, 3120), "expected" to 2753),
            "egcd" to egcdSteps(17, 3120),
            "small" to small,
            "big" to mapOf("p" to hexnum(key.p), "q" to hexnum(key.q), "n" to hexnum(key.n), "e" to 3,
                "d" to hexnum(key.d), "m" to hexnum(m), "c" to hexnum(c)),
            "decrypted" to back,
        ))
    }
}
