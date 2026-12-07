/** Challenge 4 — Detect single-character XOR: find the one encrypted line. */
object C04 {
    fun solve(): Solution {
        val lines = readLines("data/4.txt")
        val bests = lines.map { bestSingle(it.unhex()) }
        val win = bests.indices.maxBy { bests[it].score } // on a tie the earlier line wins
        val key = bests[win].key
        val plaintext = xorSingle(lines[win].unhex(), key).decodeToString()
        return Solution(plaintext, mapOf(
            "per_line" to bests.mapIndexed { i, best ->
                mapOf("line" to i + 1, "key" to best.key, "score" to best.score)
            },
            "winner" to mapOf(
                "line" to win + 1, "key" to key, "ciphertext" to lines[win], "plaintext" to plaintext),
        ))
    }
}
