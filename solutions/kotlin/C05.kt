/** Challenge 5 — Implement repeating-key XOR. */
object C05 {
    const val PLAINTEXT =
        "Burning 'em, if you ain't quick and nimble\n" +
            "I go crazy when I hear a cymbal"
    const val KEY = "ICE"

    fun solve(): Solution {
        val ct = xorRepeat(PLAINTEXT.toByteArray(), KEY.toByteArray()).hex()
        return Solution(ct, mapOf("plaintext" to PLAINTEXT, "key" to KEY, "ciphertext" to ct))
    }
}
