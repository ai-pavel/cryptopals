import java.math.BigInteger;

/** DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43. */
public final class Dsa {
    private Dsa() {}

    public static final BigInteger P = new BigInteger(
        "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76"
            + "c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232"
            + "c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1",
        16);
    public static final BigInteger Q = new BigInteger("f4f47f05794b256174bba6e9b396a7707e563c5b", 16);
    public static final BigInteger G = new BigInteger(
        "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389"
            + "b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88"
            + "7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291",
        16);

    public record Signature(BigInteger r, BigInteger s) {}

    public static BigInteger digest(byte[] message) {
        return BigMath.fromBytes(Hashes.sha1(message));
    }

    /** Signs the hash h with private key x and nonce k. strict = false skips the r != 0 check. */
    public static Signature sign(BigInteger x, BigInteger h, BigInteger k, BigInteger g, boolean strict) {
        var r = g.modPow(k, P).mod(Q);
        var s = BigMath.invmod(k, Q).multiply(h.add(x.multiply(r))).mod(Q);
        if (strict && (r.signum() == 0 || s.signum() == 0)) throw new IllegalArgumentException("unusable nonce");
        return new Signature(r, s);
    }

    public static Signature sign(BigInteger x, BigInteger h, BigInteger k) {
        return sign(x, h, k, G, true);
    }

    /** strict = false models an implementation that forgets to check that r and s lie between 0 and q. */
    public static boolean verify(BigInteger y, BigInteger h, Signature sig, BigInteger g, boolean strict) {
        if (strict && !(inRange(sig.r()) && inRange(sig.s()))) return false;
        var w = BigMath.invmod(sig.s(), Q);
        var u1 = h.multiply(w).mod(Q);
        var u2 = sig.r().multiply(w).mod(Q);
        var v = g.modPow(u1, P).multiply(y.modPow(u2, P)).mod(P).mod(Q);
        return v.equals(sig.r());
    }

    public static boolean verify(BigInteger y, BigInteger h, Signature sig) {
        return verify(y, h, sig, G, true);
    }

    private static boolean inRange(BigInteger v) {
        return v.signum() > 0 && v.compareTo(Q) < 0;
    }

    /** x = (s*k - h) / r mod q: knowing one nonce gives away the private key. */
    public static BigInteger keyFromNonce(BigInteger h, Signature sig, BigInteger k) {
        return sig.s().multiply(k).subtract(h).multiply(BigMath.invmod(sig.r(), Q)).mod(Q);
    }

    /** SHA-1 of the key written as lowercase hex text, as the challenge defines it. */
    public static String fingerprint(BigInteger x) {
        return Lib.hex(Hashes.sha1(Lib.bytes(BigMath.hexnum(x))));
    }
}
