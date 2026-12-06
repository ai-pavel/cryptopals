import java.math.BigInteger;

/**
 * Challenge 43 — DSA key recovery from nonce.
 *
 * The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
 * k until g^k mod p mod q equals r, then solve the signing equation for the private key.
 */
public final class C43 {
    static final String MESSAGE = "For those that envy a MC it can be hazardous to your health\n"
        + "So be friendly, a matter of life and death, just like a etch-a-sketch\n";
    static final BigInteger Y = new BigInteger(
        "84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc"
            + "d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb"
            + "095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17",
        16);
    static final Dsa.Signature SIGNATURE = new Dsa.Signature(
        new BigInteger("548099063082341131477253921760299949438196259240"),
        new BigInteger("857042759984254168557880549501802188789837994940"));
    static final String EXPECTED_FINGERPRINT = "0954edd5e0afe5542a4adf012611a91912a3ec16";

    public static Lib.Result solve() {
        // Our own DSA works: sign and verify with a fresh key.
        var rng = new Lib.Rng(43);
        var qMinus1 = Dsa.Q.subtract(BigInteger.ONE);
        var xOwn = BigInteger.ONE.add(BigMath.randBelow(rng, qMinus1));
        var kOwn = BigInteger.ONE.add(BigMath.randBelow(rng, qMinus1));
        var hOwn = Dsa.digest(Lib.bytes("hello, DSA"));
        var yOwn = Dsa.G.modPow(xOwn, Dsa.P);
        var sigOwn = Dsa.sign(xOwn, hOwn, kOwn);
        var own = Lib.obj("r", BigMath.hexnum(sigOwn.r()), "s", BigMath.hexnum(sigOwn.s()),
            "valid", Dsa.verify(yOwn, hOwn, sigOwn),
            "tampered_valid", Dsa.verify(yOwn, hOwn.add(BigInteger.ONE), sigOwn),
            "key_from_known_nonce", Dsa.keyFromNonce(hOwn, sigOwn, kOwn).equals(xOwn));

        // The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
        var h = Dsa.digest(Lib.bytes(MESSAGE));
        int found = -1;
        var gk = BigInteger.ONE;
        for (int k = 1; k < 1 << 16; k++) {
            gk = gk.multiply(Dsa.G).mod(Dsa.P);
            if (gk.mod(Dsa.Q).equals(SIGNATURE.r())) {
                found = k;
                break;
            }
        }
        var nonce = BigInteger.valueOf(found);
        var x = Dsa.keyFromNonce(h, SIGNATURE, nonce);
        var fingerprint = Dsa.fingerprint(x);

        return new Lib.Result(fingerprint, Lib.obj(
            "digest", BigMath.hexnum(h),
            "own", own,
            "k", found,
            "x", BigMath.hexnum(x),
            "public_key_matches", Dsa.G.modPow(x, Dsa.P).equals(Y),
            "resigned_matches", Dsa.sign(x, h, nonce).equals(SIGNATURE),
            "fingerprint", fingerprint,
            "fingerprint_ok", fingerprint.equals(EXPECTED_FINGERPRINT)));
    }
}
