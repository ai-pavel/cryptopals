import java.math.BigInteger
import java.math.BigInteger.ONE
import java.math.BigInteger.TWO

/**
 * Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).
 *
 * A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
 * anyone can construct a different public key under which someone else's signature verifies:
 * in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
 */
object C61 {
    const val MESSAGE = "I, Alice, wrote this"
    private val ASN1_SHA1 = "3021300906052b0e03021a05000414".unhex()
    /** Odd numbers below 2000 with no divisor among 3, 5, ..., 43: the primes from 3 on. */
    private val SMALL_PRIMES = (3 until 2000 step 2).filter { n -> (3 until 45 step 2).all { d -> d >= n || n % d != 0 } }
    const val PRIME_BITS = 260
    private val N = Ec.N

    data class Signature(val r: BigInteger, val s: BigInteger)

    /** A prime p = 2 * (product of distinct small primes) + 1, the small primes, and the candidates tried. */
    class SmoothPrime(val p: BigInteger, val factors: List<Int>, val tries: Int)

    fun digest(message: ByteArray): BigInteger = fromBytes(sha256(message)).mod(N)

    fun ecdsaSign(message: ByteArray, d: BigInteger, k: BigInteger): Signature {
        val r = Ec.mul(k, Ec.G)!!.x.mod(N)
        return Signature(r, ((digest(message) + d * r) * invmod(k, N)).mod(N))
    }

    fun ecdsaVerify(message: ByteArray, sig: Signature, publicKey: Ec.Point?, base: Ec.Point? = Ec.G): Boolean {
        val w = invmod(sig.s, N)
        val point = Ec.add(Ec.mul((digest(message) * w).mod(N), base), Ec.mul((sig.r * w).mod(N), publicKey))
        return point != null && point.x.mod(N) == sig.r
    }

    /** PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest. */
    fun pad(message: ByteArray, size: Int): BigInteger {
        val tail = byteArrayOf(0) + ASN1_SHA1 + sha1(message)
        return fromBytes(byteArrayOf(0, 1) + ByteArray(size - 2 - tail.size) { 0xff.toByte() } + tail)
    }

    /** A smooth prime (see SmoothPrime) for which every number in `roots` is a primitive root. */
    fun smoothPrime(rng: Rng, banned: Set<Int>, roots: List<BigInteger>): SmoothPrime {
        var tries = 0
        while (true) {
            tries++
            val chosen = mutableListOf<Int>()
            var product = TWO
            while (product.bitLength() < PRIME_BITS) {
                val f = SMALL_PRIMES[rng.randint(0, SMALL_PRIMES.size - 1)]
                if (f !in chosen && f !in banned) {
                    chosen += f
                    product *= f.toBigInteger()
                }
            }
            val p = product + ONE
            if (!isPrime(p)) continue
            val primitive = roots.all { g -> (listOf(2) + chosen).none { f -> g.modPow(product / f.toBigInteger(), p) == ONE } }
            if (primitive) return SmoothPrime(p, chosen.sorted(), tries)
        }
    }

    /** Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time. */
    fun dlogSmooth(g: BigInteger, y: BigInteger, p: BigInteger, factors: List<Int>): BigInteger {
        val moduli = factors.map { it.toBigInteger() }
        val residues = moduli.map { f ->
            val cofactor = (p - ONE) / f
            val gf = g.modPow(cofactor, p) // both now live in the subgroup of order f
            val yf = y.modPow(cofactor, p)
            var e = 0
            var cur = ONE
            while (cur != yf) {
                cur = (cur * gf).mod(p)
                e++
            }
            e.toBigInteger()
        }
        return Subgroup.crt(residues, moduli).first
    }

    private fun randomScalar(rng: Rng) = ONE + randBelow(rng, N - ONE)

    private fun hexPoint(point: Ec.Point?) = listOf(hexnum(point!!.x), hexnum(point.y))

    fun solve(): Solution {
        val rng = Rng(61)
        val message = MESSAGE.toByteArray()

        // --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
        val d = randomScalar(rng)
        val qAlice = Ec.mul(d, Ec.G)
        val sig = ecdsaSign(message, d, randomScalar(rng))
        val (r, s) = sig
        val dEve = randomScalar(rng)
        val u1 = (digest(message) * invmod(s, N)).mod(N)
        val u2 = (r * invmod(s, N)).mod(N)
        val bigR = Ec.add(Ec.mul(u1, Ec.G), Ec.mul(u2, qAlice)) // the point the verifier reconstructs
        val gEve = Ec.mul(invmod((u1 + u2 * dEve).mod(N), N), bigR)
        val qEve = Ec.mul(dEve, gEve)
        val ecdsaForged = ecdsaVerify(message, sig, qEve, base = gEve)
        val ecdsa = mapOf(
            "r" to hexnum(r), "s" to hexnum(s),
            "alice_key" to hexPoint(qAlice),
            "eve_base" to hexPoint(gEve),
            "eve_key" to hexPoint(qEve),
            "alice_verifies" to ecdsaVerify(message, sig, qAlice),
            "eve_verifies" to ecdsaForged,
            "eve_base_has_order_n" to (Ec.mul(N, gEve) == null),
            "keys_differ" to (qEve != qAlice),
        )

        // --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
        val key = rsaKeygen(rng)
        val padded = pad(message, (key.n.bitLength() + 7) / 8)
        val signature = padded.modPow(key.d, key.n)
        val roots = listOf(signature, padded)
        val p = smoothPrime(rng, emptySet(), roots)
        val q = smoothPrime(rng, p.factors.toSet(), roots)
        val ep = dlogSmooth(signature, padded, p.p, listOf(2) + p.factors)
        val eq = dlogSmooth(signature, padded, q.p, listOf(2) + q.factors)
        val (pOrder, qOrder) = (p.p - ONE) to (q.p - ONE)
        val qHalf = qOrder shr 1 // p-1 and q-1 share only the factor 2
        val eEve = Subgroup.crt(listOf(ep, eq.mod(qHalf)), listOf(pOrder, qHalf)).first
        val nEve = p.p * q.p
        val rsaForged = signature.modPow(eEve, nEve) == padded
        val rsa = mapOf(
            "alice_n" to hexnum(key.n),
            "signature" to hexnum(signature),
            "alice_verifies" to (signature.modPow(key.e, key.n) == padded),
            "p" to hexnum(p.p), "q" to hexnum(q.p),
            "p_factors" to p.factors, "q_factors" to q.factors,
            "candidates_tried" to p.tries + q.tries,
            "eve_e" to hexnum(eEve), "eve_n" to hexnum(nEve),
            "eve_n_larger" to (nEve > key.n),
            "eve_verifies" to rsaForged,
            "eve_has_private_key" to (padded.modPow(eEve, nEve).modPow(invmod(eEve, pOrder * qOrder), nEve) == padded),
        )

        val forged = listOf(ecdsaForged, rsaForged).count { it }
        return Solution("$forged/2", mapOf("message" to MESSAGE, "ecdsa" to ecdsa, "rsa" to rsa))
    }
}
