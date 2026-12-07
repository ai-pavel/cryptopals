import java.math.BigInteger

/**
 * Challenge 33 — Implement Diffie-Hellman.
 *
 * Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
 * value to your own secret gives the same number on both sides.
 */
object C33 {
    fun exchange(rng: Rng, p: BigInteger, g: BigInteger): Map<String, BigInteger> {
        val a = randBelow(rng, p)
        val b = randBelow(rng, p)
        val bigA = g.modPow(a, p)
        val bigB = g.modPow(b, p)
        return mapOf("p" to p, "g" to g, "a" to a, "b" to b, "A" to bigA, "B" to bigB,
            "s_alice" to bigB.modPow(a, p), "s_bob" to bigA.modPow(b, p))
    }

    fun agreed(exchange: Map<String, BigInteger>) = exchange["s_alice"] == exchange["s_bob"]

    fun solve(): Solution {
        val rng = Rng(33)
        val small = exchange(rng, 37.toBigInteger(), 5.toBigInteger())
        val big = exchange(rng, NIST_P, NIST_G)
        val key = sha1(toBytes(big.getValue("s_alice"))).copyOf(16).hex() // 128 bits of key material from the shared secret
        return Solution(key, mapOf(
            "small" to small.mapValues { it.value.intValueExact() },
            "big" to big.mapValues { hexnum(it.value) },
            "match" to (agreed(small) && agreed(big)),
            "key" to key,
        ))
    }
}
