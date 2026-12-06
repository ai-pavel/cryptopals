import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.
 *
 * The point addition formulas never use the curve's b. If Alice does not check that the point she
 * receives is on her curve, we can send points from other curves (same a, different b) that have
 * small-order subgroups, learn her secret modulo each small order, and combine the residues.
 */
public final class C59 {
    static final byte[] MESSAGE = Lib.bytes("crazy flamboyant for the rap enjoyment");

    /** A curve that differs from ours only in b, with the number of points on it (given in the statement). */
    record WeakCurve(int b, BigInteger order) {}

    static final WeakCurve[] WEAK_CURVES = {
        new WeakCurve(210, new BigInteger("233970423115425145550826547352470124412")),
        new WeakCurve(504, new BigInteger("233970423115425145544350131142039591210")),
        new WeakCurve(727, new BigInteger("233970423115425145545378039958152057148")),
    };

    /** Alice answers any point with a MAC keyed by secret * point; she never validates the point. */
    static final class Alice {
        private final BigInteger secret;
        int queries;

        Alice(BigInteger secret) {
            this.secret = secret;
        }

        byte[] respond(Ec.Point point) {
            queries++;
            return mac(Ec.mul(secret, point), MESSAGE);
        }
    }

    static byte[] mac(Ec.Point point, byte[] message) {
        var key = point == null ? "O" : point.x() + "," + point.y();
        return BigMath.hmacSha256(Lib.bytes(key), message);
    }

    static BigInteger randomScalar(Lib.Rng rng) {
        return BigInteger.ONE.add(BigMath.randBelow(rng, Ec.N.subtract(BigInteger.ONE)));
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(59);

        // A normal handshake works: both sides derive the same point.
        BigInteger aSecret = randomScalar(rng), bSecret = randomScalar(rng);
        boolean handshakeOk = Ec.mul(aSecret, Ec.mul(bSecret, Ec.G)).equals(Ec.mul(bSecret, Ec.mul(aSecret, Ec.G)));

        var secret = randomScalar(rng);
        var alice = new Alice(secret);

        var residues = new ArrayList<BigInteger>();
        var moduli = new ArrayList<BigInteger>();
        var steps = new ArrayList<Map<String, Object>>();
        var product = BigInteger.ONE;
        for (var curve : WEAK_CURVES) {
            var b = BigInteger.valueOf(curve.b());
            for (int r : Subgroup.smallFactors(curve.order())) {
                var order = BigInteger.valueOf(r);
                if (r == 2 || moduli.contains(order) || product.compareTo(Ec.N) > 0) continue;
                Ec.Point h = null;
                while (h == null) { // a point of order r on the weak curve
                    h = Ec.mul(curve.order().divide(order), Ec.randomPoint(rng, b));
                }
                var tag = alice.respond(h);
                Ec.Point k = null;
                int residue = 0;
                while (!Arrays.equals(mac(k, MESSAGE), tag)) { // k runs through 0*h, 1*h, 2*h, ...
                    k = Ec.add(k, h);
                    residue++;
                }
                residues.add(BigInteger.valueOf(residue));
                moduli.add(order);
                product = product.multiply(order);
                steps.add(Lib.obj("b", curve.b(), "r", r, "x", BigMath.hexnum(h.x()), "on_real_curve", Ec.onCurve(h),
                    "on_weak_curve", Ec.onCurve(h, b), "residue", residue));
            }
        }

        var found = Subgroup.crt(residues, moduli);
        return new Lib.Result(BigMath.hexnum(found.x()), Lib.obj(
            "base_order_is_n", Ec.mul(Ec.N, Ec.G) == null,
            "handshake_ok", handshakeOk,
            "real_b", Ec.B.intValueExact(),
            "steps", steps,
            "queries", alice.queries,
            "modulus_bits", found.m().bitLength(),
            "n_bits", Ec.N.bitLength(),
            "secret", BigMath.hexnum(found.x()),
            "correct", found.x().equals(secret)));
    }
}
