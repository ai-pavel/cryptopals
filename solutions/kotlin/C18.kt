import java.util.Base64

/** Challenge 18 — Implement CTR, the stream cipher mode. */
object C18 {
    const val KEY = "YELLOW SUBMARINE"
    val CIPHERTEXT: ByteArray = Base64.getDecoder().decode(
        "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==")

    fun solve(): Solution {
        val key = KEY.toByteArray()
        var plain = ByteArray(0)
        val steps = CIPHERTEXT.blocks().mapIndexed { i, block ->
            val counter = counterBlocks(0, 1, first = i.toLong()) // nonce || block number
            val stream = ecbEncrypt(key, counter).copyOf(block.size)
            val pt = block xor stream
            plain += pt
            mapOf("counter" to counter.hex(), "keystream" to stream.hex(), "ct" to block.hex(), "pt" to pt.hex())
        }
        val text = plain.decodeToString()
        return Solution(text, mapOf(
            "key" to KEY,
            "nonce" to 0,
            "steps" to steps,
            "plaintext" to text,
            // the library-style helper agrees
            "roundtrip" to ctr(key, 0, text.toByteArray()).contentEquals(CIPHERTEXT),
        ))
    }
}
