/**
 * Challenge 27 — Recover the key from CBC with IV=Key.
 *
 * If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
 * P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
 */
object C27 {
    private val KEY = Rng(27).bytes(16)
    const val MESSAGE = "comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon"

    /** The receiver's error; it carries the decrypted bytes, as real systems often do. */
    class NotAscii(val plain: ByteArray) : RuntimeException()

    fun receive(ct: ByteArray) {
        val plain = cbcDecrypt(KEY, KEY, ct) // the bug: the key doubles as the IV
        if (plain.any { it < 0 }) throw NotAscii(plain) // a signed byte below zero is a value above 127
    }

    fun solve(): Solution {
        val ct = cbcEncrypt(KEY, KEY, pkcs7Pad(MESSAGE.toByteArray()))
        val c1 = ct.copyOf(BLOCK)
        val forged = c1 + ByteArray(BLOCK) + c1 + ct.copyOfRange(3 * BLOCK, ct.size)

        val leaked = try {
            receive(forged)
            ByteArray(0)
        } catch (e: NotAscii) {
            e.plain
        }
        val p = leaked.blocks()
        val key = p[0] xor p[2]

        val decrypted = cbcDecrypt(key, key, ct).copyOf(MESSAGE.length)
        return Solution(key.hex(), mapOf(
            "cipher" to ct.hexBlocks(),
            "forged" to forged.hexBlocks(),
            "error_plain" to leaked.hexBlocks(),
            "key" to key.hex(),
            "correct" to key.contentEquals(KEY),
            "decrypted_with_key" to decrypted.toString(Charsets.ISO_8859_1),
        ))
    }
}
