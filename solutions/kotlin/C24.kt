/**
 * Challenge 24 — Create the MT19937 stream cipher and break it.
 *
 * The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
 * enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
 */
object C24 {
    val KNOWN = "A".repeat(14)
    const val START = 1_700_000_000 // virtual clock, as in challenge 22
    const val WINDOW = 3600

    /** Is this password-reset token just MT19937 seeded with a recent timestamp? Returns the seed or -1. */
    fun timeSeedOf(token: ByteArray, now: Int): Int =
        (now downTo now - WINDOW + 1).firstOrNull { Mt19937.keystream(it, token.size).contentEquals(token) } ?: -1

    fun solve(): Solution {
        val rng = Rng(24)
        val seed = rng.randint(0, 0xFFFF)
        val prefix = rng.bytes(rng.randint(4, 20))
        val known = KNOWN.toByteArray()
        val ct = Mt19937.crypt(seed, prefix + known)

        // Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
        val from = ct.size - known.size
        val want = ct.copyOfRange(from, ct.size) xor known // the keystream those bytes must have had
        val found = (0..0xFFFF).first { guess ->
            Mt19937.keystream(guess, ct.size).copyOfRange(from, ct.size).contentEquals(want)
        }
        val plaintext = Mt19937.crypt(found, ct)

        // Part 2: tell a time-seeded token from a truly random one.
        val issued = START + rng.randint(0, 600)
        val now = issued + rng.randint(1, 600)
        val weakToken = Mt19937.keystream(issued, 16)
        val strongToken = rng.bytes(16) // stands in for a token from a real random source

        return Solution("$found", mapOf(
            "ciphertext" to ct.hex(),
            "prefix_len" to prefix.size,
            "known" to KNOWN,
            "seed" to found,
            "seeds_tried" to found + 1,
            "correct" to (found == seed),
            "plaintext" to plaintext.hex(),
            "tokens" to listOf(weakToken, strongToken).map { token ->
                mapOf("token" to token.hex(), "seed" to timeSeedOf(token, now), "now" to now)
            },
        ))
    }
}
