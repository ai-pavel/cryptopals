import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Map;

/**
 * Challenge 58 — Pollard's Method for Catching Kangaroos.
 *
 * When a discrete logarithm is known to lie in an interval, it can be found in about the square
 * root of the interval's size. Combined with the residues from small-subgroup confinement, this
 * recovers a secret even when the small subgroups reveal only part of it.
 */
public final class C58 {
    static final BigInteger P = new BigInteger(
        "11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369"
            + "848233294239851519212341844337347119899874391456329785623");
    static final BigInteger Q = new BigInteger("335062023296420808191071248367701059461");
    static final BigInteger G = new BigInteger(
        "62295233533396129697815926608474108588988135873845993997829017993606363556674025855516778300905856"
            + "7397963466103140082647486611657350811560630587013183357");
    static final BigInteger Y_20 = new BigInteger(
        "77600738480326895053950057056773658766546291892980527757545976074466175586003940767648142360819916"
            + "43094239886772481052254010323780165093955236429914607119");
    static final BigInteger Y_40 = new BigInteger(
        "93888974780133995506941146144987906910341874530893552596026140741329188438998332773974481442458832"
            + "25611726912025846772975325932794909655215329941809013733");

    public static Lib.Result solve() {
        // The two sample targets from the statement.
        var samples = new ArrayList<Map<String, Object>>();
        for (int bits : new int[] {20, 40}) {
            var y = bits == 20 ? Y_20 : Y_40;
            var run = Subgroup.kangaroo(P, G, y, BigInteger.ZERO, BigInteger.ONE.shiftLeft(bits));
            samples.add(Lib.obj("index", run.index().longValueExact(), "k", run.k(), "tame_steps", run.tameSteps(),
                "wild_steps", run.wildSteps(), "range_bits", bits, "correct", G.modPow(run.index(), P).equals(y)));
        }

        // Bob again: the small subgroups give only x mod r this time.
        var rng = new Lib.Rng(58);
        var bob = new Subgroup.Bob(rng, P, G, Q);
        var known = Subgroup.confine(rng, bob, P, Subgroup.smallFactors(P.subtract(BigInteger.ONE).divide(Q)), Q);
        BigInteger n = known.x(), r = known.m();
        // x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
        var yShifted = bob.publicKey.multiply(G.modPow(Q.subtract(n), P)).mod(P);
        var bound = Q.subtract(BigInteger.ONE).divide(r);
        var run = Subgroup.kangaroo(P, G.modPow(r, P), yShifted, BigInteger.ZERO, bound);
        var x = n.add(run.index().multiply(r));

        return new Lib.Result(BigMath.hexnum(x), Lib.obj(
            "samples", samples,
            "steps", known.steps(),
            "known_bits", r.bitLength(),
            "q_bits", Q.bitLength(),
            "residue", BigMath.hexnum(n),
            "range_bits", bound.bitLength(),
            "kangaroo", Lib.obj("k", run.k(), "tame_steps", run.tameSteps(), "wild_steps", run.wildSteps(),
                "m", BigMath.hexnum(run.index())),
            "secret", BigMath.hexnum(x),
            "correct", x.equals(bob.secret)));
    }
}
