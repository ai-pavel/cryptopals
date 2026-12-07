/**
 * Challenge 50 — Hashing with CBC-MAC.
 *
 * With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
 * We write the new script, then add one "glue" block that steers the chain back into the state
 * the original script starts from, and append the original script after it.
 */
object C50 {
    private val KEY = "YELLOW SUBMARINE".toByteArray()
    const val ORIGINAL = "alert('MZA who was that?');\n"
    const val TARGET = "296b8d7cb78a243dda4d0a61d33bbdd1"
    const val PAYLOAD = "alert('Ayo, the Wu is back!');//"
    private val LINE_BREAKERS = setOf<Byte>(0x0A, 0x0D, 0xE2.toByte()) // LF, CR and the lead byte of U+2028/U+2029 would end the comment

    /** The last block of a CBC encryption with a zero IV: the chain's state after the data. */
    fun lastBlock(data: ByteArray): ByteArray = cbcEncrypt(KEY, ByteArray(16), data).takeLast(16).toByteArray()

    fun cbcMac(message: ByteArray): ByteArray = lastBlock(pkcs7Pad(message))

    fun solve(): Solution {
        val original = ORIGINAL.toByteArray()
        // The glue block lands inside a // comment, so it must not contain a line break.
        // Vary a counter in the comment until it does not.
        var tries = 0
        var prefix: ByteArray
        var glue: ByteArray
        do {
            prefix = (PAYLOAD + tries.toString().padStart(16, '0')).toByteArray() // exactly three blocks
            glue = lastBlock(prefix) xor original                     // CBC state after the new script, XOR block 0
            tries++
        } while (glue.any { it in LINE_BREAKERS })
        val forged = prefix + glue + original.copyOfRange(16, original.size)

        val mac = cbcMac(forged).hex()
        return Solution(mac, mapOf(
            "original" to ORIGINAL,
            "original_mac" to cbcMac(original).hex(),
            "target" to TARGET,
            "tries" to tries,
            "forged_blocks" to forged.hexBlocks(),
            "glue_block" to prefix.size / 16,
            "forged_mac" to mac,
            "match" to (mac == TARGET),
        ))
    }
}
