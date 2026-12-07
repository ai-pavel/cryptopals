import java.io.File
import java.math.BigInteger

/**
 * Challenge 44 — DSA nonce recovery from repeated nonce.
 *
 * r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
 * two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
 */
object C44 {
    private val Y = BigInteger(
        "2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519" +
            "b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d" +
            "83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821",
        16,
    )
    const val EXPECTED_FINGERPRINT = "ca8f6f7c66fa362d40760d135b763eb8527d3d52"

    /** One signed message from the file; m is its SHA-1 as a number. */
    class Signed(val msg: String, val sig: Dsa.Signature, val m: BigInteger)

    /** The file repeats four lines: msg, s and r (decimal), m (hex). Messages keep their trailing space. */
    fun readSignatures(path: String): List<Signed> {
        val cur = mutableMapOf<String, String>()
        return File(path).readLines().mapNotNull { line ->
            val (name, value) = line.split(": ", limit = 2).let { it[0] to it.getOrElse(1) { "" } }
            cur[name] = value
            if (name != "m") return@mapNotNull null
            val sig = Dsa.Signature(BigInteger(cur.getValue("r")), BigInteger(cur.getValue("s")))
            Signed(cur.getValue("msg"), sig, BigInteger(value, 16)).also { cur.clear() }
        }
    }

    fun solve(): Solution {
        val sigs = readSignatures("data/44.txt")

        // Group signatures by r; any group with two members shares a nonce.
        val firstWithR = mutableMapOf<BigInteger, Int>()
        val pairs = sigs.indices.mapNotNull { i -> firstWithR.putIfAbsent(sigs[i].sig.r, i)?.let { listOf(it, i) } }

        val used = pairs[0]
        val (a, b) = sigs[used[0]] to sigs[used[1]]
        val sDiff = (a.sig.s - b.sig.s).mod(Dsa.Q)
        val k = ((a.m - b.m) * invmod(sDiff, Dsa.Q)).mod(Dsa.Q)
        val x = Dsa.keyFromNonce(a.m, a.sig, k)
        val fingerprint = Dsa.fingerprint(x)

        return Solution(fingerprint, mapOf(
            "signatures" to sigs.map {
                mapOf("msg" to it.msg, "r" to hexnum(it.sig.r), "s" to hexnum(it.sig.s), "m" to hexnum(it.m))
            },
            "pairs" to pairs,
            "used" to used,
            "k" to hexnum(k),
            "x" to hexnum(x),
            "public_key_matches" to (Dsa.G.modPow(x, Dsa.P) == Y),
            "fingerprint" to fingerprint,
            "fingerprint_ok" to (fingerprint == EXPECTED_FINGERPRINT),
        ))
    }
}
