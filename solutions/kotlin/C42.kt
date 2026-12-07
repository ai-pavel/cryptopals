import java.math.BigInteger

/**
 * Challenge 42 — Bleichenbacher's e=3 RSA Attack.
 *
 * A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
 * that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
 * take an ordinary cube root: no private key is involved.
 */
object C42 {
    private val MESSAGE = "hi mom".toByteArray()
    private val ASN1_SHA1 = "3021300906052b0e03021a05000414".unhex()
    const val SIZE = 128 // bytes in a 1024-bit modulus

    /** ASN.1 HASH: what must follow the 00 separator. */
    fun digestInfo(message: ByteArray): ByteArray = ASN1_SHA1 + sha1(message)

    fun block(n: BigInteger, signature: BigInteger): ByteArray = toBytes(signature.modPow(THREE, n), SIZE)

    fun sloppyVerify(n: BigInteger, message: ByteArray, signature: BigInteger): Boolean {
        val block = block(n, signature)
        if (block[0] != 0.toByte() || block[1] != 1.toByte()) return false
        var i = 2
        while (i < SIZE && block[i] == 0xFF.toByte()) i++
        if (i == 2 || i == SIZE || block[i] != 0.toByte()) return false
        val expected = digestInfo(message)
        val end = minOf(i + 1 + expected.size, SIZE)
        return block.copyOfRange(i + 1, end).contentEquals(expected) // the bug: ignores what follows
    }

    fun strictVerify(n: BigInteger, message: ByteArray, signature: BigInteger): Boolean =
        block(n, signature).contentEquals(padded(message))

    /** The only correct block: 00 01 FF ... FF 00 ASN.1 HASH, with the hash at the very end. */
    fun padded(message: ByteArray): ByteArray {
        val tail = byteArrayOf(0) + digestInfo(message)
        return byteArrayOf(0, 1) + ByteArray(SIZE - 2 - tail.size) { 0xFF.toByte() } + tail
    }

    fun solve(): Solution {
        val key = rsaKeygen(Rng(42), 512)
        val n = key.n

        val prefix = byteArrayOf(0, 1, 0xFF.toByte(), 0) + digestInfo(MESSAGE)
        val target = fromBytes(prefix.copyOf(SIZE)) // zero-filled to the full size
        val forged = icbrt(target) + BigInteger.ONE // the next integer up: its cube keeps the prefix intact
        val cube = forged.pow(3)

        val real = fromBytes(padded(MESSAGE)).modPow(key.d, n)
        val accepted = sloppyVerify(n, MESSAGE, forged)
        return Solution(accepted.toString(), mapOf(
            "message" to MESSAGE.decodeToString(),
            "digest" to sha1(MESSAGE).hex(),
            "prefix" to prefix.hex(),
            "forged" to hexnum(forged),
            "cubed" to toBytes(cube, SIZE).hex(),
            "garbage_len" to SIZE - prefix.size,
            "wraps_modulus" to (cube >= n),
            "sloppy_accepts_forged" to accepted,
            "strict_accepts_forged" to strictVerify(n, MESSAGE, forged),
            "strict_accepts_real" to strictVerify(n, MESSAGE, real),
        ))
    }
}
