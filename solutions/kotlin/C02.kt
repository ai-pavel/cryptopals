import kotlin.experimental.xor

/** Challenge 2 — Fixed XOR. */
object C02 {
    const val A = "1c0111001f010100061a024b53535009181c"
    const val B = "686974207468652062756c6c277320657965"

    fun solve(): Solution {
        val out = A.unhex().zip(B.unhex()) { x, y -> x xor y }.toByteArray().hex()
        return Solution(out, mapOf("a" to A, "b" to B, "out" to out))
    }
}
