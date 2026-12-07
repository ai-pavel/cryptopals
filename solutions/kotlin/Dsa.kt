import java.math.BigInteger

/** DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43. */
object Dsa {
    val P = BigInteger(
        "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76" +
            "c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232" +
            "c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1",
        16,
    )
    val Q = BigInteger("f4f47f05794b256174bba6e9b396a7707e563c5b", 16)
    val G = BigInteger(
        "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389" +
            "b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88" +
            "7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291",
        16,
    )

    data class Signature(val r: BigInteger, val s: BigInteger)

    fun digest(message: ByteArray): BigInteger = fromBytes(sha1(message))

    /** Signs the hash h with private key x and nonce k. strict = false skips the r != 0 check. */
    fun sign(x: BigInteger, h: BigInteger, k: BigInteger, g: BigInteger = G, strict: Boolean = true): Signature {
        val r = g.modPow(k, P).mod(Q)
        val s = (invmod(k, Q) * (h + x * r)).mod(Q)
        require(!strict || (r.signum() != 0 && s.signum() != 0)) { "unusable nonce" }
        return Signature(r, s)
    }

    /** strict = false models an implementation that forgets to check that r and s lie between 0 and q. */
    fun verify(y: BigInteger, h: BigInteger, sig: Signature, g: BigInteger = G, strict: Boolean = true): Boolean {
        if (strict && !(inRange(sig.r) && inRange(sig.s))) return false
        val w = invmod(sig.s, Q)
        val u1 = (h * w).mod(Q)
        val u2 = (sig.r * w).mod(Q)
        val v = (g.modPow(u1, P) * y.modPow(u2, P)).mod(P).mod(Q)
        return v == sig.r
    }

    private fun inRange(v: BigInteger) = v.signum() > 0 && v < Q

    /** x = (s*k - h) / r mod q: knowing one nonce gives away the private key. */
    fun keyFromNonce(h: BigInteger, sig: Signature, k: BigInteger): BigInteger =
        ((sig.s * k - h) * invmod(sig.r, Q)).mod(Q)

    /** SHA-1 of the key written as lowercase hex text, as the challenge defines it. */
    fun fingerprint(x: BigInteger): String = sha1(hexnum(x).toByteArray()).hex()
}
