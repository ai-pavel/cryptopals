/**
 * Challenge 14 — Byte-at-a-time ECB decryption (Harder).
 *
 * Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
 * We first find how many bytes align our input to a block boundary, then attack as before.
 */
object C14 {
    private val rng = Rng(14)
    private val KEY = rng.bytes(16)
    private val PREFIX = rng.bytes(rng.randint(5, 40))

    fun oracle(data: ByteArray): ByteArray = ecbEncrypt(KEY, pkcs7Pad(PREFIX + data + C12.SECRET))

    /** Index of the first block that equals the next one, or -1. */
    fun firstDouble(ct: ByteArray): Int = ct.hexBlocks().zipWithNext().indexOfFirst { (a, b) -> a == b }

    fun solve(): Solution {
        // 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
        //    The extra bytes beyond 32 are exactly what completes the prefix's last block.
        val probe = mutableListOf<Map<String, Int>>()
        var n = 2 * BLOCK - 1
        var start = -1
        while (start < 0 && n < 3 * BLOCK - 1) {
            n++
            start = firstDouble(oracle(filler(n)))
            probe += mapOf("n" to n, "double" to start)
        }
        val align = n - 2 * BLOCK // bytes needed to finish the prefix's last block
        val prefixLen = start * BLOCK - align

        // 2. Secret length, as in challenge 12 but behind the aligned prefix.
        val base = oracle(filler(align)).size
        var k = 1
        while (oracle(filler(align + k)).size == base) k++
        val secretLen = base - start * BLOCK - k

        // 3. The challenge 12 attack, with every block index shifted by `start`.
        val recovered = ByteArray(secretLen)
        val steps = (0 until secretLen).map { i ->
            val pad = BLOCK - 1 - i % BLOCK
            val known = filler(pad) + recovered.copyOf(i)
            val tail = known.copyOfRange(known.size - (BLOCK - 1), known.size)
            val out = oracle(filler(align) + C12.dictionary(tail) + filler(pad)).hexBlocks().drop(start)
            val target = out[256 + i / BLOCK]
            val found = out.indexOf(target)
            recovered[i] = found.toByte()
            mapOf("i" to i, "pad" to pad, "block" to i / BLOCK,
                "tail" to tail.hex(), "target" to target, "byte" to found)
        }

        val text = recovered.decodeToString()
        return Solution(text.substringBefore('\n'), mapOf(
            "probe" to probe,
            "align" to align,
            "start_block" to start,
            "prefix_len" to prefixLen,
            "prefix_len_correct" to (prefixLen == PREFIX.size),
            "secret_len" to secretLen,
            "steps" to steps,
            "recovered" to text,
        ))
    }
}
