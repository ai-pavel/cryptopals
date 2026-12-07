// Shared primitives for the cryptopals solutions (Kotlin).

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.experimental.xor

/** A challenge result: the answer and the data for the visualization. */
class Solution(val answer: String, val data: Map<String, Any?>)

/** The best single-byte key and its score. */
data class Best(val key: Int, val score: Int)

/** The AES block size in bytes. */
const val BLOCK = 16

// English letter frequencies in per mille (a..z); the space is the most frequent character.
private val FREQ = intArrayOf(
    82, 15, 28, 43, 127, 22, 20, 61, 70, 2, 8, 40, 24, 67, 75, 19, 1, 60, 63, 91, 28, 10,
    24, 2, 20, 1,
)
private const val SPACE = 130
private const val PENALTY = -200 // non-printable byte

private val BYTE_SCORE = IntArray(256) { b ->
    val c = b.toChar().lowercaseChar()
    when {
        b != 10 && b !in 32..126 -> PENALTY
        c == ' ' -> SPACE
        c in 'a'..'z' -> FREQ[c - 'a']
        else -> 0
    }
}

/** A byte as the number 0..255 it stands for (Kotlin bytes are signed). */
fun Byte.unsigned(): Int = toInt() and 0xff

/** Integer measure of how English-like the data is, identical in every language. */
fun score(data: ByteArray): Int = data.sumOf { BYTE_SCORE[it.unsigned()] }

fun xorSingle(data: ByteArray, key: Int): ByteArray = ByteArray(data.size) { data[it] xor key.toByte() }

fun xorRepeat(data: ByteArray, key: ByteArray): ByteArray = ByteArray(data.size) { data[it] xor key[it % key.size] }

/** Byte-wise XOR of two arrays, as long as the shorter one. */
infix fun ByteArray.xor(other: ByteArray): ByteArray = ByteArray(minOf(size, other.size)) { this[it] xor other[it] }

/** Best single-byte key. On a tie the smaller key wins (maxBy keeps the first maximum). */
fun bestSingle(data: ByteArray): Best = (0..255).map { Best(it, score(xorSingle(data, it))) }.maxBy { it.score }

fun hamming(a: ByteArray, b: ByteArray): Int = a.zip(b) { x, y -> (x xor y).countOneBits() }.sum()

/** Non-empty lines of a file, trimmed. */
fun readLines(path: String): List<String> = File(path).readLines().map { it.trim() }.filter { it.isNotEmpty() }

/** A base64 file (with newlines) → bytes. */
fun readBase64(path: String): ByteArray = Base64.getMimeDecoder().decode(File(path).readText())

/** A file with one base64 string per line → one byte array per line. */
fun readBase64Lines(path: String): List<ByteArray> = readLines(path).map { Base64.getDecoder().decode(it) }

fun ByteArray.hex(): String = toHexString()

fun String.unhex(): ByteArray = hexToByteArray()

/** n bytes of 'A': the attacker's favourite filler. */
fun filler(n: Int): ByteArray = ByteArray(n) { 'A'.code.toByte() }

/** Appends N bytes of value N so the length becomes a multiple of size (a full block if aligned). */
fun pkcs7Pad(data: ByteArray, size: Int = BLOCK): ByteArray {
    val n = size - data.size % size
    return data + ByteArray(n) { n.toByte() }
}

/** Strips PKCS#7 padding; throws IllegalArgumentException if the padding is malformed. */
fun pkcs7Unpad(data: ByteArray): ByteArray {
    require(data.isNotEmpty() && data.size % BLOCK == 0) { "bad_length" }
    val n = data.last().unsigned()
    require(n in 1..BLOCK) { "bad_value" }
    require(data.takeLast(n).all { it.unsigned() == n }) { "mismatch" }
    return data.copyOf(data.size - n)
}

/** The data split into 16-byte blocks (the last one may be shorter). */
fun ByteArray.blocks(): List<ByteArray> = (indices step BLOCK).map { copyOfRange(it, minOf(it + BLOCK, size)) }

/** The 16-byte blocks as hex strings: handy for JSON and for comparing blocks. */
fun ByteArray.hexBlocks(): List<String> = blocks().map { it.hex() }

/** Number of 16-byte blocks that duplicate an earlier block. */
fun countRepeats(data: ByteArray): Int = data.hexBlocks().let { it.size - it.toSet().size }

/** Only the AES block transform comes from javax.crypto; the modes are written by hand. */
private fun aes(mode: Int, key: ByteArray, data: ByteArray): ByteArray {
    val aes = Cipher.getInstance("AES/ECB/NoPadding").apply { init(mode, SecretKeySpec(key, "AES")) }
    return ByteArray(data.size).also { out ->
        for (i in data.indices step BLOCK) aes.doFinal(data, i, BLOCK, out, i)
    }
}

fun ecbEncrypt(key: ByteArray, data: ByteArray): ByteArray = aes(Cipher.ENCRYPT_MODE, key, data)

fun ecbDecrypt(key: ByteArray, data: ByteArray): ByteArray = aes(Cipher.DECRYPT_MODE, key, data)

/** CBC: each plaintext block is XORed with the previous ciphertext block before encryption. */
fun cbcEncrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
    val out = ByteArray(data.size)
    var prev = iv
    for (i in data.indices step BLOCK) {
        prev = ecbEncrypt(key, data.copyOfRange(i, i + BLOCK) xor prev)
        prev.copyInto(out, i)
    }
    return out
}

/** CBC decryption: block i is XORed with ciphertext block i-1, i.e. with `iv || data` at the same offset. */
fun cbcDecrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray = ecbDecrypt(key, data) xor (iv + data)

/**
 * xorshift32: deterministic "randomness", so every language produces the same trace.
 *
 * The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
 */
class Rng(seed: Int) {
    private var x: UInt = (seed.toUInt() xor 0x9E3779B9u).let { if (it == 0u) 1u else it }

    fun u32(): UInt {
        x = x xor (x shl 13)
        x = x xor (x shr 17)
        x = x xor (x shl 5)
        return x
    }

    /** Uniform-ish integer in [lo, hi]. */
    fun randint(lo: Int, hi: Int): Int = lo + (u32() % (hi - lo + 1).toUInt()).toInt()

    fun bytes(n: Int): ByteArray = ByteArray(n) { (u32() shr 16).toByte() }
}

/** CTR counter blocks: 64-bit little-endian nonce || 64-bit little-endian block number, for blocks first..<first+n. */
fun counterBlocks(nonce: Long, n: Int, first: Long = 0): ByteArray =
    ByteBuffer.allocate(n * BLOCK).order(ByteOrder.LITTLE_ENDIAN).apply {
        for (i in 0 until n) putLong(nonce).putLong(first + i)
    }.array()

/** CTR: encrypt a running counter and XOR the result with the data. The same call decrypts. */
fun ctr(key: ByteArray, nonce: Long, data: ByteArray): ByteArray =
    data xor ecbEncrypt(key, counterBlocks(nonce, (data.size + BLOCK - 1) / BLOCK))

// How often each letter (a..z) starts an English word, in per mille. Used for the first column of a text.
private val FIRST_FREQ = intArrayOf(
    117, 44, 52, 32, 28, 40, 16, 42, 73, 5, 9, 24, 38, 23, 76, 43, 2, 28, 67, 160, 12, 8,
    55, 1, 8, 1,
)

/**
 * Score for bytes that each start a line: capital letters, weighted by word-initial frequency.
 *
 * XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
 * equally good keys under score(). Expecting capitals at the start of a line breaks the tie.
 */
fun scoreFirst(data: ByteArray): Int = data.sumOf {
    when (val b = it.unsigned()) {
        in 'A'.code..'Z'.code -> FIRST_FREQ[b - 'A'.code]
        in 'a'.code..'z'.code -> FIRST_FREQ[b - 'a'.code] / 2
        else -> BYTE_SCORE[b]
    }
}

/** Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key. */
fun bestColumnKey(column: ByteArray, first: Boolean): Int =
    (0..255).maxBy { key -> xorSingle(column, key).let { if (first) scoreFirst(it) else score(it) } }

/** 32-bit words as the non-negative numbers they stand for, ready for JSON. */
fun IntArray.toUInts(): List<UInt> = map { it.toUInt() }

/**
 * MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.
 *
 * Words are kept in Ints: the arithmetic wraps to 32 bits by itself, and `ushr` is the logical shift.
 */
class Mt19937 private constructor(private val mt: IntArray) {
    private var index = N

    constructor(seed: Int) : this(IntArray(N).also { mt ->
        mt[0] = seed
        for (i in 1 until N) mt[i] = 1812433253 * (mt[i - 1] xor (mt[i - 1] ushr 30)) + i
    })

    /** A copy of the current state words. */
    fun state(): IntArray = mt.copyOf()

    private fun twist() {
        for (i in 0 until N) {
            val y = (mt[i] and UPPER) or (mt[(i + 1) % N] and LOWER)
            mt[i] = mt[(i + M) % N] xor (y ushr 1) xor (if (y and 1 != 0) MATRIX else 0)
        }
        index = 0
    }

    /** Next state word before tempering. */
    fun raw(): Int {
        if (index >= N) twist()
        return mt[index++]
    }

    fun next(): Int = temper(raw())

    companion object {
        const val N = 624
        private const val M = 397
        private const val UPPER = 0x80000000.toInt()
        private const val LOWER = 0x7FFFFFFF
        private const val MATRIX = 0x9908B0DF.toInt()
        private const val B = 0x9D2C5680.toInt()
        private const val C = 0xEFC60000.toInt()

        /** A generator that continues from a full 624-word state (used to clone one). */
        fun fromState(state: IntArray) = Mt19937(state.copyOf())

        /** The four tempering steps, returned one by one so they can be shown. */
        fun temperStages(y: Int): IntArray {
            val y1 = y xor (y ushr 11)
            val y2 = y1 xor ((y1 shl 7) and B)
            val y3 = y2 xor ((y2 shl 15) and C)
            return intArrayOf(y1, y2, y3, y3 xor (y3 ushr 18))
        }

        fun temper(y: Int): Int = temperStages(y)[3]

        /** Inverts the tempering steps in reverse order; returns each intermediate value. */
        fun untemperStages(y: Int): IntArray {
            val y3 = y xor (y ushr 18)                 // a shift by >= 16 undoes itself in one step
            val y2 = y3 xor ((y3 shl 15) and C)        // same for a left shift by 15 with this mask
            var y1 = y2
            repeat(4) { y1 = y2 xor ((y1 shl 7) and B) } // 7 bits recovered per round
            var y0 = y1
            repeat(2) { y0 = y1 xor (y0 ushr 11) }       // 11 bits recovered per round
            return intArrayOf(y3, y2, y1, y0)
        }

        fun untemper(y: Int): Int = untemperStages(y)[3]

        /** n keystream bytes: each 32-bit output contributes 4 bytes, least significant first. */
        fun keystream(seed: Int, n: Int): ByteArray {
            val gen = Mt19937(seed)
            val out = ByteBuffer.allocate((n + 3) / 4 * 4).order(ByteOrder.LITTLE_ENDIAN)
            while (out.hasRemaining()) out.putInt(gen.next())
            return out.array().copyOf(n)
        }

        fun crypt(seed: Int, data: ByteArray): ByteArray = data xor keystream(seed, data.size)
    }
}
