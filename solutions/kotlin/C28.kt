/** Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message). */
object C28 {
    private val KEY = Rng(28).bytes(16)
    const val MESSAGE = "transfer 100 coins to alice"

    fun mac(message: ByteArray): ByteArray = sha1(KEY + message)

    fun verify(message: ByteArray, tag: ByteArray): Boolean = mac(message).contentEquals(tag)

    fun solve(): Solution {
        val tag = mac(MESSAGE.toByteArray())
        val tampered = MESSAGE.replace("100", "900")
        val unkeyed = sha1(tampered.toByteArray()) // without the key the best an outsider can do is hash the message alone
        fun check(case: String, message: String, tag: ByteArray) = mapOf(
            "case" to case, "message" to message, "tag" to tag.hex(), "valid" to verify(message.toByteArray(), tag))
        return Solution(tag.hex(), mapOf(
            "test_vector" to mapOf("input" to "abc", "sha1" to sha1("abc".toByteArray()).hex(),
                "expected" to "a9993e364706816aba3e25717850c26c9cd0d89d"),
            "key_len" to KEY.size,
            "checks" to listOf(
                check("original", MESSAGE, tag),
                check("tampered_message", tampered, tag),
                check("tag_without_key", tampered, unkeyed),
            ),
        ))
    }
}
