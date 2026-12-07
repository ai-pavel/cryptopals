/**
 * Challenge 29 — Break a SHA-1 keyed MAC using length extension.
 *
 * A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
 * a valid MAC for key || message || padding || extra without ever knowing the key.
 */
object C29 {
    const val MESSAGE = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
    const val EXTRA = ";admin=true"
    private val rng = Rng(29)
    private val KEY = rng.bytes(rng.randint(4, 24)) // the attacker knows neither the key nor its length

    fun verify(message: ByteArray, tag: ByteArray): Boolean = sha1(KEY + message).contentEquals(tag)

    fun solve(): Solution {
        val message = MESSAGE.toByteArray()
        val extra = EXTRA.toByteArray()
        val tag = sha1(KEY + message)
        val registers = tag.words(bigEndian = true) // the digest is the internal state a..e

        val steps = mutableListOf<Map<String, Any?>>()
        var forgedMessage = ByteArray(0)
        var forgedTag = ByteArray(0)
        var keyLen = 0
        for (guess in 0..32) {
            keyLen = guess
            // The padding the server's hash already absorbed.
            val glue = mdPadding((guess + message.size).toLong(), bigEndian = true)
            val candidate = message + glue + extra
            val newTag = sha1(extra, registers, (guess + message.size + glue.size).toLong())
            val ok = verify(candidate, newTag)
            steps += mapOf("key_len" to guess, "glue_len" to glue.size, "tag" to newTag.hex(), "valid" to ok)
            if (ok) {
                forgedMessage = candidate
                forgedTag = newTag
                break
            }
        }

        return Solution(forgedTag.hex(), mapOf(
            "message" to MESSAGE,
            "extra" to EXTRA,
            "original_tag" to tag.hex(),
            "registers" to registers.toUInts(),
            "steps" to steps,
            "key_len" to keyLen,
            "key_len_correct" to (keyLen == KEY.size),
            "forged_message" to forgedMessage.hex(),
            "forged_tag" to forgedTag.hex(),
            "accepted" to verify(forgedMessage, forgedTag),
        ))
    }
}
