/** Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand). */
object C01 {
    const val INPUT =
        "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f" +
            "6e6f7573206d757368726f6f6d"
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    fun base64Encode(data: ByteArray): String = buildString {
        for (chunk in data.asList().chunked(3)) {
            // 24 bits, missing bytes are zeros
            val n = (0..2).fold(0) { acc, j -> acc shl 8 or (chunk.getOrNull(j)?.unsigned() ?: 0) }
            for (j in 0..3) append(if (j <= chunk.size) ALPHABET[n shr (18 - 6 * j) and 63] else '=') // '=' padding
        }
    }

    fun solve(): Solution {
        val b64 = base64Encode(INPUT.unhex())
        return Solution(b64, mapOf("input_hex" to INPUT, "base64" to b64))
    }
}
