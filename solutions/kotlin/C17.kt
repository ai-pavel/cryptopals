import kotlin.experimental.xor

/**
 * Challenge 17 — The CBC padding oracle.
 *
 * The server only says whether the padding of a decrypted message is valid. That single bit is
 * enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
 */
object C17 {
    private val rng = Rng(17)
    private val KEY = rng.bytes(16)

    class Message(val iv: ByteArray, val ct: ByteArray, val pick: Int)

    fun encryptOne(): Message {
        val lines = readBase64Lines("data/17.txt")
        val pick = rng.randint(0, lines.size - 1)
        val iv = rng.bytes(16)
        return Message(iv, cbcEncrypt(KEY, iv, pkcs7Pad(lines[pick])), pick)
    }

    /** The oracle: everything the attacker ever learns. */
    fun paddingOk(iv: ByteArray, ct: ByteArray): Boolean = try {
        pkcs7Unpad(cbcDecrypt(KEY, iv, ct))
        true
    } catch (e: IllegalArgumentException) {
        false
    }

    fun solve(): Solution {
        val message = encryptOne()
        val chain = listOf(message.iv) + message.ct.blocks()
        val padded = ByteArray(message.ct.size)
        var queries = 0

        val steps = (1 until chain.size).flatMap { b ->
            val prev = chain[b - 1]
            val target = chain[b]
            val inter = IntArray(BLOCK) // AES^-1(target): what the cipher outputs before the CBC XOR
            (BLOCK - 1 downTo 0).map { pos ->
                val pad = BLOCK - pos
                // Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
                val forged = ByteArray(BLOCK) { j -> if (j > pos) (inter[j] xor pad).toByte() else 0 }
                var tries = 0
                fun accepted(): Boolean {
                    tries++
                    return paddingOk(forged, target)
                }
                val guess = (0..255).first { guess ->
                    forged[pos] = guess.toByte()
                    // "...02 02" would also pass for the last byte. Changing byte 14 breaks that but keeps "...01".
                    accepted() && (pos != BLOCK - 1 || run {
                        forged[14] = forged[14] xor 0xFF.toByte()
                        accepted().also { forged[14] = forged[14] xor 0xFF.toByte() }
                    })
                }
                queries += tries
                inter[pos] = guess xor pad
                val prevByte = prev[pos].unsigned()
                padded[(b - 1) * BLOCK + pos] = (inter[pos] xor prevByte).toByte()
                mapOf("block" to b - 1, "pos" to pos, "pad" to pad, "guess" to guess, "tries" to tries,
                    "inter" to inter[pos], "prev" to prevByte, "byte" to (inter[pos] xor prevByte))
            }
        }

        val text = pkcs7Unpad(padded).decodeToString()
        return Solution(text, mapOf(
            "picked" to message.pick,
            "iv" to message.iv.hex(),
            "blocks" to message.ct.hexBlocks(),
            "steps" to steps,
            "queries" to queries,
            "padded" to padded.hex(),
            "plaintext" to text,
        ))
    }
}
