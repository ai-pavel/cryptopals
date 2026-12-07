import java.nio.ByteBuffer
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.
 *
 * The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
 * Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).
 */
object MdHash {
    /** Block numbers a, b that collide, their common output and how many candidates were tried. */
    data class Collision(val a: Int, val b: Int, val out: Int, val tries: Int)

    /** How many times the compression function ran. */
    var calls = 0

    private val ciphers = HashMap<Int, Cipher>() // one keyed cipher per state

    private fun cipher(h: Int): Cipher = Cipher.getInstance("AES/ECB/NoPadding").apply {
        init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteBuffer.allocate(16).putInt(h).array(), "AES"))
    }

    fun compress(h: Int, block: ByteArray, bits: Int): Int {
        calls++
        val out = ciphers.getOrPut(h) { cipher(h) }.doFinal(block)
        return ByteBuffer.wrap(out).getInt() ushr (32 - bits)
    }

    /** The i-th candidate message block: just the counter as 16 bytes. */
    fun block(i: Int): ByteArray = ByteBuffer.allocate(16).putLong(8, i.toLong()).array()

    /** Runs whole 16-byte blocks through the compression function, without the final padding. */
    fun absorb(h: Int, data: ByteArray, bits: Int): Int = data.blocks().fold(h) { s, b -> compress(s, b, bits) }

    /** The padding block carries the message length — the Merkle–Damgård strengthening. */
    fun finish(h: Int, totalLen: Int, bits: Int): Int = compress(h, block(totalLen), bits)

    fun md(data: ByteArray, h: Int, bits: Int): Int = finish(absorb(h, data, bits), data.size, bits)

    /**
     * Finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).
     *
     * With h1 == h2 it finds two different blocks.
     */
    fun collide(h1: Int, h2: Int, bits: Int): Collision {
        val seen1 = HashMap<Int, Int>()
        val seen2 = HashMap<Int, Int>()
        var t = 0
        while (true) {
            val x = compress(h1, block(t), bits)
            if (h1 == h2) {
                seen1.putIfAbsent(x, t)?.let { return Collision(it, t, x, t + 1) }
            } else {
                val y = compress(h2, block(t), bits)
                seen1.putIfAbsent(x, t)
                seen2.putIfAbsent(y, t)
                seen2[x]?.let { return Collision(t, it, x, t + 1) }
                seen1[y]?.let { return Collision(it, t, y, t + 1) }
            }
            t++
        }
    }
}
