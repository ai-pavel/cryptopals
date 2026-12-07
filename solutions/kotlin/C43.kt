import java.math.BigInteger

/**
 * Challenge 43 — DSA key recovery from nonce.
 *
 * The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
 * k until g^k mod p mod q equals r, then solve the signing equation for the private key.
 */
object C43 {
    const val MESSAGE = "For those that envy a MC it can be hazardous to your health\n" +
        "So be friendly, a matter of life and death, just like a etch-a-sketch\n"
    private val Y = BigInteger(
        "84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc" +
            "d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb" +
            "095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17",
        16,
    )
    private val SIGNATURE = Dsa.Signature(
        BigInteger("548099063082341131477253921760299949438196259240"),
        BigInteger("857042759984254168557880549501802188789837994940"),
    )
    const val EXPECTED_FINGERPRINT = "0954edd5e0afe5542a4adf012611a91912a3ec16"

    fun solve(): Solution {
        // Our own DSA works: sign and verify with a fresh key.
        val rng = Rng(43)
        val qMinus1 = Dsa.Q - BigInteger.ONE
        val xOwn = BigInteger.ONE + randBelow(rng, qMinus1)
        val kOwn = BigInteger.ONE + randBelow(rng, qMinus1)
        val hOwn = Dsa.digest("hello, DSA".toByteArray())
        val yOwn = Dsa.G.modPow(xOwn, Dsa.P)
        val sigOwn = Dsa.sign(xOwn, hOwn, kOwn)
        val own = mapOf("r" to hexnum(sigOwn.r), "s" to hexnum(sigOwn.s),
            "valid" to Dsa.verify(yOwn, hOwn, sigOwn),
            "tampered_valid" to Dsa.verify(yOwn, hOwn + BigInteger.ONE, sigOwn),
            "key_from_known_nonce" to (Dsa.keyFromNonce(hOwn, sigOwn, kOwn) == xOwn))

        // The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
        val h = Dsa.digest(MESSAGE.toByteArray())
        var gk = BigInteger.ONE
        val found = (1 until (1 shl 16)).first {
            gk = (gk * Dsa.G).mod(Dsa.P)
            gk.mod(Dsa.Q) == SIGNATURE.r
        }
        val nonce = found.toBigInteger()
        val x = Dsa.keyFromNonce(h, SIGNATURE, nonce)
        val fingerprint = Dsa.fingerprint(x)

        return Solution(fingerprint, mapOf(
            "digest" to hexnum(h),
            "own" to own,
            "k" to found,
            "x" to hexnum(x),
            "public_key_matches" to (Dsa.G.modPow(x, Dsa.P) == Y),
            "resigned_matches" to (Dsa.sign(x, h, nonce) == SIGNATURE),
            "fingerprint" to fingerprint,
            "fingerprint_ok" to (fingerprint == EXPECTED_FINGERPRINT),
        ))
    }
}
