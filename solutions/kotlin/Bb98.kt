import java.math.BigInteger
import java.math.BigInteger.ONE
import java.math.BigInteger.TWO

/** Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48. */
object Bb98 {
    /** A closed range [lo, hi] that may still contain the plaintext. */
    data class Interval(val lo: BigInteger, val hi: BigInteger)

    /** The server's leak: does the decryption start with 00 02? Also counts the queries. */
    class Oracle(private val key: RsaKey) : (BigInteger) -> Boolean {
        private val size = (key.n.bitLength() + 7) / 8
        private val low = TWO shl 8 * (size - 2)    // 2B
        private val high = THREE shl 8 * (size - 2) // 3B
        var calls = 0
            private set

        override fun invoke(c: BigInteger): Boolean {
            calls++
            return rsaDecrypt(key, c).let { low <= it && it < high }
        }
    }

    /** 00 02 [non-zero random bytes] 00 [message], `size` bytes in total. */
    fun pkcs1Pad(rng: Rng, message: ByteArray, size: Int): ByteArray {
        val filler = generateSequence { rng.bytes(1)[0] }.filter { it != 0.toByte() }.take(size - 3 - message.size)
        return byteArrayOf(0, 2) + filler.toList().toByteArray() + byteArrayOf(0) + message
    }

    /** Returns the padded plaintext as a number and one trace entry per round. */
    fun attack(
        n: BigInteger, e: BigInteger, c: BigInteger, conforming: (BigInteger) -> Boolean,
    ): Pair<BigInteger, List<Map<String, Any?>>> {
        val size = (n.bitLength() + 7) / 8
        val b = ONE shl 8 * (size - 2)
        val b2 = TWO * b
        val b3 = THREE * b
        fun works(s: BigInteger) = conforming((c * s.modPow(e, n)).mod(n))

        var intervals = listOf(Interval(b2, b3 - ONE))
        val steps = mutableListOf<Map<String, Any?>>()
        var s = BigInteger.ZERO
        var i = 1
        while (true) {
            val phase: String
            if (i == 1) { // step 2a: the first multiplier, from n / 3B up
                phase = "2a"
                s = ceilDiv(n, b3)
                while (!works(s)) s += ONE
            } else if (intervals.size > 1) { // step 2b: several intervals left, keep counting up
                phase = "2b"
                s += ONE
                while (!works(s)) s += ONE
            } else { // step 2c: one interval, jump straight to good candidates
                phase = "2c"
                val (lo, hi) = intervals[0]
                var r = ceilDiv(TWO * (hi * s - b2), n)
                search@ while (true) {
                    s = ceilDiv(b2 + r * n, hi)
                    val last = floorDiv(b3 - ONE + r * n, lo)
                    while (s <= last) {
                        if (works(s)) break@search
                        s += ONE
                    }
                    r += ONE
                }
            }

            // Step 3: every interval is narrowed by what the new multiplier tells us.
            val merged = intervals.flatMap { (lo, hi) ->
                var r = ceilDiv(lo * s - b3 + ONE, n)
                val rMax = floorDiv(hi * s - b2, n)
                buildList {
                    while (r <= rMax) {
                        val newLo = lo.max(ceilDiv(b2 + r * n, s))
                        val newHi = hi.min(floorDiv(b3 - ONE + r * n, s))
                        if (newLo <= newHi) add(Interval(newLo, newHi))
                        r += ONE
                    }
                }
            }.sortedWith(compareBy<Interval> { it.lo }.thenBy { it.hi })
            intervals = buildList { // union of overlapping intervals
                for (iv in merged) {
                    val prev = lastOrNull()
                    if (prev != null && iv.lo <= prev.hi + ONE) set(lastIndex, Interval(prev.lo, prev.hi.max(iv.hi)))
                    else add(iv)
                }
            }

            val width = intervals.fold(BigInteger.ZERO) { acc, iv -> acc + (iv.hi - iv.lo) }
            steps += mapOf("round" to i, "phase" to phase, "s_bits" to s.bitLength(),
                "intervals" to intervals.size, "width_bits" to width.bitLength())
            val first = intervals[0]
            if (intervals.size == 1 && first.lo == first.hi) return first.lo to steps
            i++
        }
    }

    /** The message after the first zero byte that follows 00 02. */
    fun unpad(block: ByteArray): ByteArray {
        val zero = (2 until block.size).first { block[it] == 0.toByte() }
        return block.copyOfRange(zero + 1, block.size)
    }

    fun run(seed: Int, primeBits: Int, message: String): Solution {
        val rng = Rng(seed)
        val key = rsaKeygen(rng, primeBits)
        val (n, e) = key.n to key.e
        val size = (n.bitLength() + 7) / 8
        val padded = pkcs1Pad(rng, message.toByteArray(), size)
        val c = fromBytes(padded).modPow(e, n)

        val oracle = Oracle(key)
        val (m, steps) = attack(n, e, c, oracle)
        val block = toBytes(m, size)
        val text = unpad(block).decodeToString()
        return Solution(text, mapOf(
            "modulus_bits" to n.bitLength(),
            "padded" to padded.hex(),
            "steps" to steps,
            "rounds" to steps.size,
            "queries" to oracle.calls,
            "max_intervals" to steps.maxOf { it["intervals"] as Int },
            "recovered_block" to block.hex(),
            "message" to text,
            "correct" to block.contentEquals(padded),
        ))
    }
}
