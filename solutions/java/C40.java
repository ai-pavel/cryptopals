import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Challenge 40 — Implement an E=3 RSA Broadcast attack.
 *
 * The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
 * The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
 */
public final class C40 {
    static final String MESSAGE = "The same secret sent to three friends";

    /** All the attacker sees: a modulus and the ciphertext under it. */
    record Captured(BigInteger n, BigInteger c) {}

    public static Lib.Result solve() {
        var rng = new Lib.Rng(40);
        var m = BigMath.fromBytes(Lib.bytes(MESSAGE));
        var captured = new ArrayList<Captured>();
        for (int i = 0; i < 3; i++) {
            var n = BigMath.rsaKeygen(rng).n();
            captured.add(new Captured(n, m.modPow(BigMath.THREE, n)));
        }

        // CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
        var bigN = captured.stream().map(Captured::n).reduce(BigInteger.ONE, BigInteger::multiply);
        var terms = new ArrayList<String>();
        var total = BigInteger.ZERO;
        for (var item : captured) {
            var ms = bigN.divide(item.n());
            var term = item.c().multiply(ms).multiply(BigMath.invmod(ms, item.n()));
            terms.add(BigMath.hexnum(term.mod(bigN)));
            total = total.add(term);
        }
        var cube = total.mod(bigN); // equals m^3 exactly, because m^3 < n0 * n1 * n2
        var root = BigMath.icbrt(cube);

        var text = Lib.text(BigMath.toBytes(root));
        List<Map<String, Object>> seen = captured.stream()
            .map(item -> Lib.obj("n", BigMath.hexnum(item.n()), "c", BigMath.hexnum(item.c())))
            .toList();
        return new Lib.Result(text, Lib.obj(
            "captured", seen,
            "terms", terms,
            "cube", BigMath.hexnum(cube),
            "root", BigMath.hexnum(root),
            "exact", root.pow(3).equals(cube),
            "message", text));
    }
}
