/** Challenge 10 — Implement CBC mode on top of the single-block AES primitive. */
object C10 {
    const val KEY = "YELLOW SUBMARINE"
    private val IV = ByteArray(16)

    fun solve(): Solution {
        val key = KEY.toByteArray()
        val ct = readBase64("data/10.txt")

        val padded = ByteArray(ct.size)
        var prev = IV
        val steps = ct.blocks().mapIndexed { i, block ->
            val dec = ecbDecrypt(key, block) // AES^-1 of the ciphertext block
            val pt = dec xor prev            // XOR with the previous ciphertext block
            pt.copyInto(padded, i * BLOCK)
            mapOf("ct" to block.hex(), "dec" to dec.hex(), "prev" to prev.hex(), "pt" to pt.hex())
                .also { prev = block }
        }
        val plaintext = pkcs7Unpad(padded).decodeToString()

        return Solution(plaintext.substringBefore('\n'), mapOf(
            "key" to KEY,
            "iv" to IV.hex(),
            "steps" to steps,
            "plaintext" to plaintext,
            "roundtrip" to cbcEncrypt(key, IV, padded).contentEquals(ct), // encrypting again gives the file back
        ))
    }
}
