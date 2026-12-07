import java.math.BigInteger
import java.math.BigInteger.ONE
import java.math.BigInteger.ZERO

/**
 * Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.
 *
 * Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
 */
object Subgroup {
    val MESSAGE = "crazy flamboyant for the rap enjoyment".toByteArray()

    /** What confinement learned: the secret modulo m, and one trace row per small factor. */
    class Confined(val x: BigInteger, val m: BigInteger, val steps: List<Map<String, Any?>>)

    /** A successful kangaroo hunt: the index and the cost of finding it. */
    class Run(val index: BigInteger, val k: Int, val tameSteps: Long, val wildSteps: Long)

    /** Primes below 2^16 that divide n exactly once (repeated factors are skipped). */
    fun smallFactors(n: BigInteger): List<Int> {
        var rest = n
        return (2 until (1 shl 16)).filter { d ->
            val divisor = d.toBigInteger()
            var count = 0
            while (true) {
                val (q, r) = rest.divideAndRemainder(divisor)
                if (r.signum() != 0) break
                rest = q
                count++
            }
            count == 1
        }
    }

    /** Combines x = r_i (mod m_i) for pairwise coprime moduli into x mod (product of m_i); returns (x, product). */
    fun crt(residues: List<BigInteger>, moduli: List<BigInteger>): Pair<BigInteger, BigInteger> {
        var x = ZERO
        var m = ONE
        for ((r, mod) in residues.zip(moduli)) {
            x += m * ((r - x) * invmod(m, mod)).mod(mod) // shift x by a multiple of m to fix it mod `mod`
            m *= mod
        }
        return x.mod(m) to m
    }

    fun mac(key: BigInteger, message: ByteArray): ByteArray = hmacSha256(toBytes(key), message)

    /** Completes a key agreement with whatever public key he is given — he never checks its order. */
    class Bob(rng: Rng, private val p: BigInteger, g: BigInteger, q: BigInteger) {
        val secret = randBelow(rng, q)
        val publicKey: BigInteger = g.modPow(secret, p)
        var queries = 0
            private set

        /** The MAC of MESSAGE under the shared secret h^secret. */
        fun respond(h: BigInteger): ByteArray {
            queries++
            return mac(h.modPow(secret, p), MESSAGE)
        }
    }

    /**
     * Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.
     *
     * If the factors run out first, the product is smaller.
     */
    fun confine(rng: Rng, bob: Bob, p: BigInteger, factors: List<Int>, enough: BigInteger): Confined {
        val residues = mutableListOf<BigInteger>()
        val moduli = mutableListOf<BigInteger>()
        val steps = mutableListOf<Map<String, Any?>>()
        var product = ONE
        val last = p - ONE
        for (r in factors) {
            if (product > enough) break
            val order = r.toBigInteger()
            var h = ONE
            while (h == ONE) h = (ONE + randBelow(rng, last)).modPow(last / order, p) // an element of order r
            val tag = bob.respond(h)
            var k = ONE
            var residue = 0
            while (!mac(k, MESSAGE).contentEquals(tag)) { // only r values are possible for h^x
                k = (k * h).mod(p)
                residue++
            }
            residues += residue.toBigInteger()
            moduli += order
            product *= order
            steps += mapOf("r" to r, "residue" to residue, "tries" to residue + 1)
        }
        val (x, m) = crt(residues, moduli)
        return Confined(x, m, steps)
    }

    /** Integer square root (floor) by Newton's method. */
    fun isqrt(n: BigInteger): BigInteger {
        if (n < BigInteger.TWO) return n
        var x = ONE shl (n.bitLength() + 1) / 2
        while (true) {
            val y = (x + n / x) shr 1
            if (y >= x) return x
            x = y
        }
    }

    /**
     * Finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.
     *
     * A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
     * Both jump by 2^(position mod k), so once their paths meet they stay together.
     */
    fun kangaroo(p: BigInteger, g: BigInteger, y: BigInteger, a: BigInteger, b: BigInteger): Run {
        val width = (b - a).longValueExact() // a wider interval could not be searched anyway
        val halfRoot = isqrt(b - a).longValueExact() / 2
        var k = 1
        while (((1L shl k) - 1) / k < halfRoot) k++ // mean jump of about half the square root
        val field = Barrett(p)
        while (true) {
            val jumps = List(k) { g.modPow(ONE shl it, p) }
            val kBig = k.toBigInteger()
            val n = 4 * ((1L shl k) - 1) / k // the tame kangaroo makes four times the mean jump size in steps
            var xt = 0L
            var yt = g.modPow(b, p)
            repeat(n.toInt()) {
                val j = yt.mod(kBig).toInt()
                xt += 1L shl j
                yt = field.multiply(yt, jumps[j])
            }
            var xw = 0L
            var yw = y
            var wild = 0L
            while (xw < width + xt) {
                val j = yw.mod(kBig).toInt()
                xw += 1L shl j
                yw = field.multiply(yw, jumps[j])
                wild++
                if (yw == yt) return Run(b + (xt - xw).toBigInteger(), k, n, wild)
            }
            k++ // the wild one jumped past the trap: change the jumps
        }
    }

    /**
     * Multiplication modulo p for the kangaroo's inner loop, three times faster than BigInteger's `mod`.
     *
     * Barrett's method replaces the division by a multiplication with a precomputed 1/p and a shift;
     * the estimated quotient is at most two too small, so at most two subtractions finish the job.
     */
    private class Barrett(private val p: BigInteger) {
        private val bits = p.bitLength()
        private val mu = (ONE shl 2 * bits) / p

        /** a * b mod p, for a and b below p. */
        fun multiply(a: BigInteger, b: BigInteger): BigInteger {
            val x = a * b
            val q = ((x shr (bits - 1)) * mu) shr (bits + 1) // floor(x / p), or one or two less
            var r = x - q * p
            while (r >= p) r -= p
            return r
        }
    }
}
