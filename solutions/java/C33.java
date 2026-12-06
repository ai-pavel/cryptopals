import java.math.BigInteger;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * Challenge 33 — Implement Diffie-Hellman.
 *
 * Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
 * value to your own secret gives the same number on both sides.
 */
public final class C33 {
    static Map<String, BigInteger> exchange(Lib.Rng rng, BigInteger p, BigInteger g) {
        BigInteger a = BigMath.randBelow(rng, p), b = BigMath.randBelow(rng, p);
        BigInteger bigA = g.modPow(a, p), bigB = g.modPow(b, p);
        var out = new LinkedHashMap<String, BigInteger>();
        out.put("p", p);
        out.put("g", g);
        out.put("a", a);
        out.put("b", b);
        out.put("A", bigA);
        out.put("B", bigB);
        out.put("s_alice", bigB.modPow(a, p));
        out.put("s_bob", bigA.modPow(b, p));
        return out;
    }

    /** The exchange as JSON: every number rendered the same way. */
    static Map<String, Object> render(Map<String, BigInteger> exchange, Function<BigInteger, Object> format) {
        var out = new LinkedHashMap<String, Object>();
        exchange.forEach((name, value) -> out.put(name, format.apply(value)));
        return out;
    }

    static boolean agreed(Map<String, BigInteger> exchange) {
        return exchange.get("s_alice").equals(exchange.get("s_bob"));
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(33);
        var small = exchange(rng, BigInteger.valueOf(37), BigInteger.valueOf(5));
        var big = exchange(rng, BigMath.NIST_P, BigMath.NIST_G);
        // 128 bits of key material from the shared secret
        var key = Lib.hex(Arrays.copyOf(Hashes.sha1(BigMath.toBytes(big.get("s_alice"))), 16));
        return new Lib.Result(key, Lib.obj(
            "small", render(small, BigInteger::intValueExact),
            "big", render(big, BigMath::hexnum),
            "match", agreed(small) && agreed(big),
            "key", key));
    }
}
