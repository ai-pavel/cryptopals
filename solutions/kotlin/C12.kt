import java.util.Base64

/**
 * Challenge 12 — Byte-at-a-time ECB decryption (Simple).
 *
 * The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
 * byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
 */
object C12 {
    val SECRET: ByteArray = Base64.getDecoder().decode(
        "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg" +
            "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq" +
            "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg" +
            "YnkK")
    private val KEY = Rng(12).bytes(16)

    fun oracle(data: ByteArray): ByteArray = ecbEncrypt(KEY, pkcs7Pad(data + SECRET))

    /** The dictionary of all 256 candidate blocks: the known tail followed by each possible byte. */
    fun dictionary(tail: ByteArray): ByteArray {
        val size = tail.size + 1
        return ByteArray(256 * size) { if (it % size < tail.size) tail[it % size] else (it / size).toByte() }
    }

    fun solve(): Solution {
        // 1. Block size and secret length: grow the input until the ciphertext gets longer.
        val base = oracle(ByteArray(0)).size
        val probe = mutableListOf(mapOf("n" to 0, "len" to base))
        var n = 0
        var len = base
        while (len == base) {
            n++
            len = oracle(filler(n)).size
            probe += mapOf("n" to n, "len" to len)
        }
        val blockSize = len - base
        val secretLen = base - n

        // 2. Confirm ECB: identical input blocks must give identical output blocks.
        val isEcb = countRepeats(oracle(filler(3 * blockSize))) > 0

        // 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
        //    followed by the padding that puts the unknown byte at the end of a block.
        val recovered = ByteArray(secretLen)
        val steps = (0 until secretLen).map { i ->
            val pad = blockSize - 1 - i % blockSize
            val known = filler(pad) + recovered.copyOf(i)
            val tail = known.copyOfRange(known.size - (blockSize - 1), known.size) // the 15 bytes before the unknown one
            val out = oracle(dictionary(tail) + filler(pad)).hexBlocks()
            val target = out[256 + i / blockSize]
            val found = out.indexOf(target) // which candidate block equals the target block
            recovered[i] = found.toByte()
            mapOf("i" to i, "pad" to pad, "block" to i / blockSize,
                "tail" to tail.hex(), "target" to target, "byte" to found)
        }

        val text = recovered.decodeToString()
        return Solution(text.substringBefore('\n'), mapOf(
            "probe" to probe,
            "block_size" to blockSize,
            "secret_len" to secretLen,
            "is_ecb" to isEcb,
            "steps" to steps,
            "recovered" to text,
        ))
    }
}
