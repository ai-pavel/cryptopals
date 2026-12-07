// SHA-1, MD4 and HMAC written from the specifications.
//
// Both hash functions can be resumed from a given internal state, which is what a length-extension
// attack needs. Registers are Ints: the arithmetic wraps to 32 bits by itself.

import java.nio.ByteBuffer
import java.nio.ByteOrder

private val SHA1_INIT = intArrayOf(0x67452301, 0xEFCDAB89.toInt(), 0x98BADCFE.toInt(), 0x10325476, 0xC3D2E1F0.toInt())
val MD4_INIT = intArrayOf(0x67452301, 0xEFCDAB89.toInt(), 0x98BADCFE.toInt(), 0x10325476)

private fun order(bigEndian: Boolean) = if (bigEndian) ByteOrder.BIG_ENDIAN else ByteOrder.LITTLE_ENDIAN

/** Merkle–Damgård padding for a message of totalLen bytes: 0x80, zeros, 64-bit bit length. */
fun mdPadding(totalLen: Long, bigEndian: Boolean): ByteArray {
    val zeros = Math.floorMod(55 - totalLen, 64L).toInt()
    return ByteBuffer.allocate(1 + zeros + 8).order(order(bigEndian))
        .put(0x80.toByte()).position(1 + zeros).putLong(totalLen * 8).array()
}

/** Bytes → 32-bit words. This is also how a digest turns back into the hash registers. */
fun ByteArray.words(bigEndian: Boolean): IntArray =
    IntArray(size / 4).also { ByteBuffer.wrap(this).order(order(bigEndian)).asIntBuffer().get(it) }

/** 32-bit words → bytes: the inverse of words(). */
fun IntArray.bytes(bigEndian: Boolean): ByteArray =
    ByteBuffer.allocate(size * 4).order(order(bigEndian)).apply { forEach { putInt(it) } }.array()

/** Pads the message and feeds it to the compression function block by block. */
private fun mdHash(
    data: ByteArray, state: IntArray, priorLen: Long, bigEndian: Boolean,
    compress: (IntArray, ByteArray) -> IntArray,
): ByteArray {
    val padded = data + mdPadding(priorLen + data.size, bigEndian)
    return (padded.indices step 64)
        .fold(state) { s, i -> compress(s, padded.copyOfRange(i, i + 64)) }
        .bytes(bigEndian)
}

private fun sha1Compress(state: IntArray, block: ByteArray): IntArray {
    val w = block.words(true).copyOf(80)
    for (i in 16 until 80) w[i] = (w[i - 3] xor w[i - 8] xor w[i - 14] xor w[i - 16]).rotateLeft(1)
    var (a, b, c, d, e) = state
    for (i in 0 until 80) {
        val f = when (i / 20) {
            0 -> (b and c) or (b.inv() and d)
            2 -> (b and c) or (b and d) or (c and d)
            else -> b xor c xor d
        }
        val t = a.rotateLeft(5) + f + e + SHA1_K[i / 20] + w[i]
        e = d
        d = c
        c = b.rotateLeft(30)
        b = a
        a = t
    }
    return intArrayOf(state[0] + a, state[1] + b, state[2] + c, state[3] + d, state[4] + e)
}

private val SHA1_K = intArrayOf(0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC.toInt(), 0xCA62C1D6.toInt())

/** SHA-1 of data, optionally continuing a hash that already absorbed priorLen bytes and reached this state. */
fun sha1(data: ByteArray, state: IntArray = SHA1_INIT, priorLen: Long = 0): ByteArray =
    mdHash(data, state, priorLen, true, ::sha1Compress)

// The three MD4 rounds: mixing function, message word order, shifts and additive constant.
private val MD4_MIX = listOf<(Int, Int, Int) -> Int>(
    { b, c, d -> (b and c) or (b.inv() and d) },
    { b, c, d -> (b and c) or (b and d) or (c and d) },
    { b, c, d -> b xor c xor d },
)
private val MD4_ORDER = listOf(
    intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    intArrayOf(0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15),
    intArrayOf(0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15),
)
private val MD4_SHIFTS = listOf(intArrayOf(3, 7, 11, 19), intArrayOf(3, 5, 9, 13), intArrayOf(3, 9, 11, 15))
private val MD4_ADD = intArrayOf(0, 0x5A827999, 0x6ED9EBA1)

/** The MD4 compression function: one 64-byte block applied to the four registers. */
fun md4Compress(state: IntArray, block: ByteArray): IntArray {
    val x = block.words(false)
    var (a, b, c, d) = state
    for (round in 0 until 3) {
        for (i in 0 until 16) {
            val t = a + MD4_MIX[round](b, c, d) + x[MD4_ORDER[round][i]] + MD4_ADD[round]
            // Each step updates one register; rotating the roles gives the order a, d, c, b.
            a = d
            d = c
            c = b
            b = t.rotateLeft(MD4_SHIFTS[round][i % 4])
        }
    }
    return intArrayOf(state[0] + a, state[1] + b, state[2] + c, state[3] + d)
}

/** MD4 of data, optionally continuing a hash that already absorbed priorLen bytes and reached this state. */
fun md4(data: ByteArray, state: IntArray = MD4_INIT, priorLen: Long = 0): ByteArray =
    mdHash(data, state, priorLen, false, ::md4Compress)

fun hmacSha1(key: ByteArray, message: ByteArray): ByteArray {
    val block = (if (key.size > 64) sha1(key) else key).copyOf(64) // zero-padded to the block size
    return sha1(xorSingle(block, 0x5C) + sha1(xorSingle(block, 0x36) + message))
}
