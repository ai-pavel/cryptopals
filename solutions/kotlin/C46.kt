import java.math.BigInteger
import java.util.Base64

/**
 * Challenge 46 — RSA parity oracle.
 *
 * The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
 * ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
 */
object C46 {
    private val SECRET = Base64.getDecoder().decode(
        "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==")
    const val KEEP_EVERY = 8 // the trace keeps every 8th of the 1024 steps

    fun solve(): Solution {
        val key = rsaKeygen(Rng(46), 512)
        val (n, e) = key.n to key.e
        fun isEven(c: BigInteger) = !rsaDecrypt(key, c).testBit(0)

        var c = fromBytes(SECRET).modPow(e, n)
        val twice = BigInteger.TWO.modPow(e, n)

        // The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
        // Only hi is needed for the answer: an even reply lowers it, an odd one raises lo instead.
        var hi = BigInteger.ONE
        val bits = n.bitLength()
        val steps = mutableListOf<Map<String, Any?>>()
        for (i in 1..bits) {
            c = (c * twice).mod(n)
            val even = isEven(c)
            hi = hi shl 1
            if (even) hi -= BigInteger.ONE // no wrap: the plaintext is in the lower half
            if (i % KEEP_EVERY == 0 || i == bits) {
                steps += mapOf("i" to i, "even" to even, "upper" to toBytes((n * hi) shr i).hex())
            }
        }

        val recovered = toBytes((n * hi) shr bits)
        return Solution(recovered.decodeToString(), mapOf(
            "bits" to bits,
            "queries" to bits,
            "keep_every" to KEEP_EVERY,
            "steps" to steps,
            "recovered" to recovered.decodeToString(),
            "correct" to recovered.contentEquals(SECRET),
        ))
    }
}
