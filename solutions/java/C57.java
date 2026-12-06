import java.math.BigInteger;

/**
 * Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.
 *
 * The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
 * "public key" of small order r, his answer depends only on his secret modulo r, which we can find
 * by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
 */
public final class C57 {
    static final BigInteger P = new BigInteger(
        "71997739973919110306099993177739412743227643334286989217363396439283464537000853588029739004855929"
            + "10475480089726140708102474957429903531369589969318716771");
    static final BigInteger G = new BigInteger(
        "45653563970957406554368545034838268321361061416395634877324381953436904376061178283180424182381848"
            + "96212352329118608100083187535033402010599512641674644143");
    static final BigInteger Q = new BigInteger("236234353446506858198510045061214171961");

    public static Lib.Result solve() {
        var rng = new Lib.Rng(57);
        var bob = new Subgroup.Bob(rng, P, G, Q);
        var factors = Subgroup.smallFactors(P.subtract(BigInteger.ONE).divide(Q));
        var found = Subgroup.confine(rng, bob, P, factors, Q);
        var secret = BigMath.hexnum(found.x());
        return new Lib.Result(secret, Lib.obj(
            "q_bits", Q.bitLength(),
            "factors", factors,
            "steps", found.steps(),
            "modulus_bits", found.m().bitLength(),
            "queries", bob.queries,
            "mac_checks", found.steps().stream().mapToInt(s -> (Integer) s.get("tries")).sum(),
            "secret", secret,
            "correct", found.x().equals(bob.secret)));
    }
}
