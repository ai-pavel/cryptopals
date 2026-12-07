/**
 * Challenge 30 — Break an MD4 keyed MAC using length extension.
 *
 * The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
 */
object C30 {
    const val MESSAGE = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
    const val EXTRA = ";admin=true"
    private val rng = Rng(30)
    private val KEY = rng.bytes(rng.randint(4, 24))

    fun verify(message: ByteArray, tag: ByteArray): Boolean = md4(KEY + message).contentEquals(tag)

    fun solve(): Solution {
        val message = MESSAGE.toByteArray()
        val extra = EXTRA.toByteArray()
        val tag = md4(KEY + message)
        val registers = tag.words(bigEndian = false) // four little-endian registers a..d

        val steps = mutableListOf<Map<String, Any?>>()
        var forgedMessage = ByteArray(0)
        var forgedTag = ByteArray(0)
        var keyLen = 0
        for (guess in 0..32) {
            keyLen = guess
            // The padding the server's hash already absorbed.
            val glue = mdPadding((guess + message.size).toLong(), bigEndian = false)
            val candidate = message + glue + extra
            val newTag = md4(extra, registers, (guess + message.size + glue.size).toLong())
            val ok = verify(candidate, newTag)
            steps += mapOf("key_len" to guess, "glue_len" to glue.size, "tag" to newTag.hex(), "valid" to ok)
            if (ok) {
                forgedMessage = candidate
                forgedTag = newTag
                break
            }
        }

        return Solution(forgedTag.hex(), mapOf(
            "test_vector" to mapOf("input" to "abc", "md4" to md4("abc".toByteArray()).hex(),
                "expected" to "a448017aaf21d8525fc10ae87aa6729d"),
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
