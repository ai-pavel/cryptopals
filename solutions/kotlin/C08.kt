/** Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away. */
object C08 {
    fun solve(): Solution {
        // A hex line split into AES blocks: 32 hex characters = 16 bytes.
        val lines = readLines("data/8.txt").map { it.chunked(32) }
        val repeats = lines.map { blocks -> blocks.size - blocks.toSet().size }
        val win = repeats.indices.maxBy { repeats[it] } // on a tie the earlier line wins
        return Solution("${win + 1}", mapOf(
            "per_line" to repeats.mapIndexed { i, n -> mapOf("line" to i + 1, "repeats" to n) },
            "winner" to mapOf("line" to win + 1, "blocks" to lines[win]),
        ))
    }
}
