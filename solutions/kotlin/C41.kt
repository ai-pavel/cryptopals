import java.math.BigInteger

/**
 * Challenge 41 — Implement unpadded message recovery oracle.
 *
 * Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
 * by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
 */
object C41 {
    const val MESSAGE = "{ time: 1356304276, social: '555-55-5555' }"

    /** Decrypts anything once; remembers hashes of what it has already seen. */
    class Server(private val key: RsaKey) {
        private val seen = mutableSetOf<String>()

        fun decrypt(c: BigInteger): BigInteger {
            require(seen.add(sha1(toBytes(c)).hex())) { "replay" }
            return rsaDecrypt(key, c)
        }
    }

    fun solve(): Solution {
        val rng = Rng(41)
        val key = rsaKeygen(rng)
        val (n, e) = key.n to key.e
        val server = Server(key)
        val c = fromBytes(MESSAGE.toByteArray()).modPow(e, n)
        server.decrypt(c) // the legitimate user already sent it

        val rejected = try {
            server.decrypt(c)
            false
        } catch (replay: IllegalArgumentException) {
            true
        }

        val s = BigInteger.TWO + randBelow(rng, n - BigInteger.TWO)
        val cBlinded = (s.modPow(e, n) * c).mod(n)
        val pBlinded = server.decrypt(cBlinded)
        val recovered = toBytes((pBlinded * invmod(s, n)).mod(n)).decodeToString()

        return Solution(recovered, mapOf(
            "n" to hexnum(n), "e" to e.intValueExact(), "c" to hexnum(c),
            "replay_rejected" to rejected,
            "s" to hexnum(s),
            "c_blinded" to hexnum(cBlinded),
            "p_blinded" to hexnum(pBlinded),
            "recovered" to recovered,
        ))
    }
}
