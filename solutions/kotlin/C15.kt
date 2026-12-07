/** Challenge 15 — PKCS#7 padding validation. */
object C15 {
    private val CASES = listOf(
        "ICE ICE BABY\u0004\u0004\u0004\u0004",
        "ICE ICE BABY\u0005\u0005\u0005\u0005",
        "ICE ICE BABY\u0001\u0002\u0003\u0004",
        "YELLOW SUBMARINE" + "\u0010".repeat(16), // a whole block of padding is valid
        "ICE ICE BABY!!!\u0001",
        "ICE ICE BABY\u0000\u0000\u0000\u0000",   // zero is never a valid padding byte
        "ICE ICE BABY\u0004\u0004\u0004",         // not a multiple of the block size
    ).map { it.toByteArray() }

    fun solve(): Solution {
        val steps = CASES.map { input ->
            try {
                val stripped = pkcs7Unpad(input).decodeToString()
                mapOf("input" to input.hex(), "valid" to true, "reason" to "ok", "stripped" to stripped)
            } catch (e: IllegalArgumentException) {
                mapOf("input" to input.hex(), "valid" to false, "reason" to e.message, "stripped" to "")
            }
        }
        return Solution(steps[0]["stripped"] as String, mapOf("steps" to steps))
    }
}
