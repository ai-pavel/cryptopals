import java.math.BigInteger;
import java.util.List;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * Challenge 45 — DSA parameter tampering.
 *
 * If an attacker may choose the generator g, signatures stop meaning anything:
 * g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
 * g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
 */
public final class C45 {
    static final List<String> MESSAGES = List.of("Hello, world", "Goodbye, world");

    /** The verdict for every message, in order. */
    static List<Boolean> accepts(Predicate<BigInteger> verifier) {
        return MESSAGES.stream().map(m -> verifier.test(Dsa.digest(Lib.bytes(m)))).toList();
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(45);
        var qMinus1 = Dsa.Q.subtract(BigInteger.ONE);
        var x = BigInteger.ONE.add(BigMath.randBelow(rng, qMinus1));
        var k = BigInteger.ONE.add(BigMath.randBelow(rng, qMinus1));

        // g = 0: the public key and every r collapse to 0.
        var g0 = BigInteger.ZERO;
        var y0 = g0.modPow(x, Dsa.P);
        var sig0 = Dsa.sign(x, Dsa.digest(Lib.bytes(MESSAGES.get(0))), k, g0, false);
        var zeroAccepts = accepts(h -> Dsa.verify(y0, h, sig0, g0, false));
        var zero = Lib.obj("y", BigMath.hexnum(y0), "r", BigMath.hexnum(sig0.r()), "s", BigMath.hexnum(sig0.s()),
            "accepts", zeroAccepts,
            "strict_accepts", accepts(h -> Dsa.verify(y0, h, sig0, g0, true)));

        // g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
        var g1 = Dsa.P.add(BigInteger.ONE);
        var y1 = g1.modPow(x, Dsa.P);
        var z = BigInteger.ONE.add(BigMath.randBelow(rng, qMinus1));
        var r1 = y1.modPow(z, Dsa.P).mod(Dsa.Q);
        var sig1 = new Dsa.Signature(r1, r1.multiply(BigMath.invmod(z, Dsa.Q)).mod(Dsa.Q));
        var oneAccepts = accepts(h -> Dsa.verify(y1, h, sig1, g1, true));
        var one = Lib.obj("y", BigMath.hexnum(y1), "z", BigMath.hexnum(z),
            "r", BigMath.hexnum(sig1.r()), "s", BigMath.hexnum(sig1.s()),
            "accepts", oneAccepts);

        long forged = Stream.concat(zeroAccepts.stream(), oneAccepts.stream()).filter(ok -> ok).count();
        return new Lib.Result(forged + "/4", Lib.obj("messages", MESSAGES, "g_zero", zero, "g_p_plus_1", one));
    }
}
