/**
 * Challenge 25 — Break "random access read/write" AES CTR.
 *
 * An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
 * ciphertext makes it return the keystream itself.
 */
object C25 {
    private val KEY = Rng(25).bytes(16)
    private const val NONCE = 0L

    /** The exposed API: replace plaintext bytes at offset and return the new ciphertext. */
    fun edit(ct: ByteArray, offset: Int, newText: ByteArray): ByteArray {
        val plain = ctr(KEY, NONCE, ct)
        newText.copyInto(plain, offset)
        return ctr(KEY, NONCE, plain)
    }

    fun solve(): Solution {
        val secret = pkcs7Unpad(ecbDecrypt("YELLOW SUBMARINE".toByteArray(), readBase64("data/25.txt")))
        val ct = ctr(KEY, NONCE, secret)

        val keystream = edit(ct, 0, ByteArray(ct.size)) // zeros XOR keystream = keystream
        val recovered = ct xor keystream

        val text = recovered.decodeToString()
        return Solution(text.substringBefore('\n'), mapOf(
            "length" to ct.size,
            "ciphertext_head" to ct.copyOf(32).hex(),
            "keystream_head" to keystream.copyOf(32).hex(),
            "plaintext_head" to recovered.copyOf(32).hex(),
            "edits" to 1,
            "plaintext" to text,
            "correct" to recovered.contentEquals(secret),
        ))
    }
}
