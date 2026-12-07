/**
 * Challenge 6 — Break repeating-key XOR (Vigenère).
 *
 * 1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
 * 2. Each column is a single-byte XOR and is broken as in challenge 3.
 */
object C06 {
    /** Average Hamming distance per byte, multiplied by 1000 (an integer). */
    fun keysizeDistance(ct: ByteArray, size: Int): Int {
        val blocks = ct.size / size
        val total = (0 until blocks - 1).sumOf { i ->
            hamming(ct.copyOfRange(i * size, (i + 1) * size), ct.copyOfRange((i + 1) * size, (i + 2) * size))
        }
        return total * 1000 / ((blocks - 1) * size)
    }

    /** Every size-th byte, starting at pos. */
    fun column(ct: ByteArray, pos: Int, size: Int): ByteArray = ct.slice(pos until ct.size step size).toByteArray()

    fun solve(): Solution {
        val ct = readBase64("data/6.txt")

        val distances = (2..40).associateWith { keysizeDistance(ct, it) }
        val size = distances.minBy { it.value }.key // on a tie the smaller size wins

        val bests = (0 until size).map { pos -> bestSingle(column(ct, pos, size)) }
        val key = ByteArray(size) { bests[it].key.toByte() }
        val plaintext = xorRepeat(ct, key).decodeToString()

        return Solution(key.decodeToString(), mapOf(
            "hamming_test" to hamming("this is a test".toByteArray(), "wokka wokka!!!".toByteArray()),
            "ciphertext" to ct.hex(),
            "keysizes" to distances.map { (s, distance) -> mapOf("size" to s, "distance" to distance) },
            "keysize" to size,
            "key_bytes" to bests.mapIndexed { pos, best ->
                mapOf("pos" to pos, "key" to best.key, "score" to best.score)
            },
            "key" to key.decodeToString(),
            "plaintext" to plaintext,
        ))
    }
}
