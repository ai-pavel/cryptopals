/** Challenge 9 — Implement PKCS#7 padding. */
object C09 {
    const val MESSAGE = "YELLOW SUBMARINE"

    fun solve(): Solution {
        val message = MESSAGE.toByteArray()
        val padded = pkcs7Pad(message, 20).hex()
        // For the player: the same message cut to every length, padded to 16-byte blocks.
        val steps = (0..message.size).map { n ->
            val out = pkcs7Pad(message.copyOf(n), 16)
            mapOf("len" to n, "pad" to out.size - n, "padded" to out.hex())
        }
        return Solution(padded, mapOf(
            "message" to MESSAGE, "block_size" to 20, "padded" to padded, "steps" to steps))
    }
}
