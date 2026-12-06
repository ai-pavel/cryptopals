import java.math.BigInteger;
import java.util.List;
import java.util.Map;

/**
 * Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.
 *
 * If the attacker controls g, the shared secret collapses to a value the attacker can name:
 * g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
 */
public final class C35 {
    static final String MESSAGE = "Ice ice baby, too cold";

    static Map<String, Object> run(Lib.Rng rng, String name, BigInteger g) {
        var p = BigMath.NIST_P;
        Dh.Party alice = new Dh.Party(rng), bob = new Dh.Party(rng);
        // The attacker rewrites g during the negotiation, so both sides accept the bad group.
        BigInteger bigA = alice.keygen(p, g), bigB = bob.keygen(p, g);
        alice.finish(bigB);
        bob.finish(bigA);
        var packet = Dh.seal(rng, alice.s(), Lib.bytes(MESSAGE));

        // What the attacker deduces from g and the public values alone.
        var last = p.subtract(BigInteger.ONE);
        var guess = switch (name) {
            case "1" -> BigInteger.ONE;
            case "p" -> BigInteger.ZERO;
            // g = p - 1: every power is 1 or p - 1; s = p - 1 only if both exponents are odd
            default -> bigA.equals(last) && bigB.equals(last) ? last : BigInteger.ONE;
        };

        return Lib.obj("g", name, "A", BigMath.hexnum(bigA), "B", BigMath.hexnum(bigB),
            "s_guess", BigMath.hexnum(guess),
            "s_correct", guess.equals(alice.s()) && guess.equals(bob.s()),
            "attacker_reads", Lib.text(Dh.openSealed(guess, packet)));
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(35);
        var p = BigMath.NIST_P;
        var cases = List.of(
            run(rng, "1", BigInteger.ONE), run(rng, "p", p), run(rng, "p-1", p.subtract(BigInteger.ONE)));
        long broken = cases.stream()
            .filter(c -> c.get("s_correct").equals(true) && c.get("attacker_reads").equals(MESSAGE))
            .count();
        return new Lib.Result(broken + "/" + cases.size(), Lib.obj("message", MESSAGE, "cases", cases));
    }
}
