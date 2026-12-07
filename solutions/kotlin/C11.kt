/**
 * Challenge 11 — An ECB/CBC detection oracle.
 *
 * The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
 * identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
 */
object C11 {
    const val TRIALS = 16
    private val PROBE = filler(48) // long enough to give two identical blocks after any 5-10 byte prefix

    /** The ciphertext and, for checking only, what the oracle secretly did. */
    class Sealed(val ct: ByteArray, val mode: String, val prefixLen: Int, val suffixLen: Int)

    fun oracle(rng: Rng, data: ByteArray): Sealed {
        val key = rng.bytes(16)
        val prefix = rng.bytes(rng.randint(5, 10))
        val suffix = rng.bytes(rng.randint(5, 10))
        val padded = pkcs7Pad(prefix + data + suffix)
        if (rng.randint(0, 1) == 0) return Sealed(ecbEncrypt(key, padded), "ECB", prefix.size, suffix.size)
        val iv = rng.bytes(16)
        return Sealed(cbcEncrypt(key, iv, padded), "CBC", prefix.size, suffix.size)
    }

    fun detect(ct: ByteArray): String = if (countRepeats(ct) > 0) "ECB" else "CBC"

    fun solve(): Solution {
        val rng = Rng(11)
        var correct = 0
        val steps = (1..TRIALS).map { trial ->
            val sealed = oracle(rng, PROBE)
            val guess = detect(sealed.ct)
            if (guess == sealed.mode) correct++
            mapOf(
                "trial" to trial,
                "mode" to sealed.mode,
                "prefix_len" to sealed.prefixLen,
                "suffix_len" to sealed.suffixLen,
                "blocks" to sealed.ct.hexBlocks(),
                "repeats" to countRepeats(sealed.ct),
                "guess" to guess,
            )
        }
        return Solution("$correct/$TRIALS", mapOf("probe_len" to PROBE.size, "steps" to steps, "correct" to correct))
    }
}
