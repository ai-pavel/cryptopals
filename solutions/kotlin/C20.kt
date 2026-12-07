/**
 * Challenge 20 — Break fixed-nonce CTR statistically.
 *
 * Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
 * key is the keystream, and now every column has a sample from every line.
 */
object C20 {
    fun solve(): Solution {
        val key = Rng(20).bytes(16)
        val ciphertexts = readBase64Lines("data/20.txt").map { ctr(key, 0, it) }

        val width = ciphertexts.minOf { it.size }
        val trueKeystream = ctr(key, 0, ByteArray(width)) // known only for scoring the result
        val keystream = ByteArray(width) { col ->
            bestColumnKey(ciphertexts.map { it[col] }.toByteArray(), col == 0).toByte()
        }
        val columns = (0 until width).map { col ->
            val k = keystream[col].unsigned()
            mapOf("col" to col, "key" to k, "correct" to (k == trueKeystream[col].unsigned()))
        }

        // XOR with the keystream cuts every line to the common width.
        val recovered = ciphertexts.map { it xor keystream }
        return Solution(recovered[0].toString(Charsets.ISO_8859_1), mapOf(
            "lines" to ciphertexts.size,
            "width" to width,
            "longest" to ciphertexts.maxOf { it.size },
            "columns" to columns,
            "recovered" to recovered.map { it.hex() },
            "correct_columns" to columns.count { it["correct"] == true },
        ))
    }
}
