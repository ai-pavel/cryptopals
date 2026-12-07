/** Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text. */
object C03 {
    const val INPUT = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"

    fun solve(): Solution {
        val ct = INPUT.unhex()
        val texts = List(256) { key -> xorSingle(ct, key) }
        val scores = texts.map(::score)
        val best = scores.indices.maxBy { scores[it] } // on a tie the smaller key wins
        val plaintext = texts[best].decodeToString()
        return Solution(plaintext, mapOf(
            "ciphertext" to INPUT,
            "candidates" to texts.indices.map { key ->
                mapOf("key" to key, "score" to scores[key], "text_hex" to texts[key].hex())
            },
            "best_key" to best,
            "plaintext" to plaintext,
        ))
    }
}
