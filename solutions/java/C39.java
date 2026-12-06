import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Challenge 39 — Implement RSA.
 *
 * Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
 * decryption are a single modular exponentiation each.
 */
public final class C39 {
    static final String MESSAGE = "RSA is just modular exponentiation";

    /** The rows of extended Euclid, for the visualization. */
    static List<Map<String, Object>> egcdSteps(int a, int b) {
        var rows = new ArrayList<Map<String, Object>>();
        int x0 = 1, x1 = 0;
        while (b != 0) {
            int q = a / b;
            rows.add(Lib.obj("a", a, "b", b, "q", q, "x", x0));
            int r = a - q * b, x = x0 - q * x1;
            a = b;
            b = r;
            x0 = x1;
            x1 = x;
        }
        rows.add(Lib.obj("a", a, "b", 0, "q", 0, "x", x0));
        return rows;
    }

    static int invmod(int a, int m) {
        return BigMath.invmod(BigInteger.valueOf(a), BigInteger.valueOf(m)).intValueExact();
    }

    static int modPow(int base, int exponent, int modulus) {
        var result = BigInteger.valueOf(base).modPow(BigInteger.valueOf(exponent), BigInteger.valueOf(modulus));
        return result.intValueExact();
    }

    public static Lib.Result solve() {
        // A toy key from a prime table, small enough to follow by hand.
        int p = 71, q = 89, e = 3;
        int n = p * q, et = (p - 1) * (q - 1);
        int d = invmod(e, et);
        int toyC = modPow(42, e, n);
        var small = Lib.obj("p", p, "q", q, "n", n, "et", et, "e", e, "d", d, "m", 42,
            "c", toyC, "back", modPow(toyC, d, n));

        // A real-sized key: two 256-bit primes.
        var key = BigMath.rsaKeygen(new Lib.Rng(39));
        var m = BigMath.fromBytes(Lib.bytes(MESSAGE));
        var c = m.modPow(key.e(), key.n());
        var back = Lib.text(BigMath.toBytes(c.modPow(key.d(), key.n())));

        return new Lib.Result(back, Lib.obj(
            "invmod_check", Lib.obj("a", 17, "m", 3120, "result", invmod(17, 3120), "expected", 2753),
            "egcd", egcdSteps(17, 3120),
            "small", small,
            "big", Lib.obj("p", BigMath.hexnum(key.p()), "q", BigMath.hexnum(key.q()), "n", BigMath.hexnum(key.n()),
                "e", 3, "d", BigMath.hexnum(key.d()), "m", BigMath.hexnum(m), "c", BigMath.hexnum(c)),
            "decrypted", back));
    }
}
