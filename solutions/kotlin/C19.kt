/**
 * Challenge 19 — Break fixed-nonce CTR mode using substitutions.
 *
 * Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
 * keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
 * Columns that only a few long lines reach have too little data — that is where guessing by hand
 * would have to take over.
 */
object C19 {
    /** Fills in the guessed keystream and returns one trace entry per column. */
    fun attack(ciphertexts: List<ByteArray>, trueKeystream: ByteArray, keystream: ByteArray): List<Map<String, Any?>> =
        keystream.indices.map { col ->
            val column = ciphertexts.filter { it.size > col }.map { it[col] }.toByteArray()
            val k = bestColumnKey(column, col == 0)
            keystream[col] = k.toByte()
            mapOf("col" to col, "samples" to column.size, "key" to k, "correct" to (k == trueKeystream[col].unsigned()))
        }

    fun solve(): Solution {
        val key = Rng(19).bytes(16)
        val plaintexts = readBase64Lines("data/19.txt")
        val ciphertexts = plaintexts.map { ctr(key, 0, it) }
        val width = plaintexts.maxOf { it.size }
        val trueKeystream = ctr(key, 0, ByteArray(width)) // known only for scoring the result

        val keystream = ByteArray(width)
        val columns = attack(ciphertexts, trueKeystream, keystream)
        val recovered = ciphertexts.map { xorRepeat(it, keystream) }
        return Solution(recovered[0].toString(Charsets.ISO_8859_1), mapOf(
            "ciphertexts" to ciphertexts.map { it.hex() },
            "columns" to columns,
            "recovered" to recovered.map { it.hex() },
            "correct_columns" to columns.count { it["correct"] == true },
            "exact_lines" to recovered.zip(plaintexts).count { (r, p) -> r.contentEquals(p) },
        ))
    }
}
