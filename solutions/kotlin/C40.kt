import java.math.BigInteger

/**
 * Challenge 40 — Implement an E=3 RSA Broadcast attack.
 *
 * The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
 * The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
 */
object C40 {
    const val MESSAGE = "The same secret sent to three friends"

    /** All the attacker sees: a modulus and the ciphertext under it. */
    class Captured(val n: BigInteger, val c: BigInteger)

    fun solve(): Solution {
        val rng = Rng(40)
        val m = fromBytes(MESSAGE.toByteArray())
        val captured = List(3) { rsaKeygen(rng).n.let { n -> Captured(n, m.modPow(THREE, n)) } }

        // CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
        val bigN = captured.fold(BigInteger.ONE) { acc, item -> acc * item.n }
        val terms = captured.map { item ->
            val ms = bigN / item.n
            item.c * ms * invmod(ms, item.n)
        }
        val cube = terms.fold(BigInteger.ZERO, BigInteger::add).mod(bigN) // equals m^3 exactly, because m^3 < n0 * n1 * n2
        val root = icbrt(cube)

        val text = toBytes(root).decodeToString()
        return Solution(text, mapOf(
            "captured" to captured.map { mapOf("n" to hexnum(it.n), "c" to hexnum(it.c)) },
            "terms" to terms.map { hexnum(it.mod(bigN)) },
            "cube" to hexnum(cube),
            "root" to hexnum(root),
            "exact" to (root.pow(3) == cube),
            "message" to text,
        ))
    }
}
