import java.math.BigInteger;

/**
 * Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.
 *
 * A point is a pair (x, y); the point at infinity (the group identity) is null.
 */
public final class Ec {
    private Ec() {}

    public static final BigInteger P = new BigInteger("233970423115425145524320034830162017933");
    public static final BigInteger A = BigInteger.valueOf(-95051);
    public static final BigInteger B = BigInteger.valueOf(11279326);
    public static final Point G = new Point(BigInteger.valueOf(182), new BigInteger("85518893674295321206118380980485522083"));
    /** The prime order of G. */
    public static final BigInteger N = new BigInteger("29246302889428143187362802287225875743");
    /** Points on the whole curve: 8 * N. */
    public static final BigInteger ORDER = new BigInteger("233970423115425145498902418297807005944");

    public record Point(BigInteger x, BigInteger y) {}

    /** Point addition. Note that the curve's b never appears: the formulas work on any curve with this a. */
    public static Point add(Point p1, Point p2) {
        if (p1 == null) return p2;
        if (p2 == null) return p1;
        BigInteger x1 = p1.x(), y1 = p1.y(), x2 = p2.x(), y2 = p2.y();
        if (x1.equals(x2) && y1.add(y2).mod(P).signum() == 0) return null;
        var m = p1.equals(p2)
            ? BigMath.THREE.multiply(x1).multiply(x1).add(A).multiply(BigMath.invmod(y1.shiftLeft(1).mod(P), P)).mod(P)
            : y2.subtract(y1).multiply(BigMath.invmod(x2.subtract(x1).mod(P), P)).mod(P);
        var x3 = m.multiply(m).subtract(x1).subtract(x2).mod(P);
        return new Point(x3, m.multiply(x1.subtract(x3)).subtract(y1).mod(P));
    }

    /** Scalar multiplication by double-and-add. */
    public static Point mul(BigInteger k, Point point) {
        Point result = null;
        for (int i = 0; i < k.bitLength(); i++) {
            if (k.testBit(i)) result = add(result, point);
            point = add(point, point);
        }
        return result;
    }

    /** True if the point lies on the curve with the given b (and our a and p). */
    public static boolean onCurve(Point point, BigInteger b) {
        if (point == null) return true;
        BigInteger x = point.x(), y = point.y();
        return y.multiply(y).subtract(x.pow(3)).subtract(A.multiply(x)).subtract(b).mod(P).signum() == 0;
    }

    public static boolean onCurve(Point point) {
        return onCurve(point, B);
    }

    /** A square root of n modulo the prime p by Tonelli–Shanks, or null if n is not a square. */
    public static BigInteger sqrtMod(BigInteger n, BigInteger p) {
        n = n.mod(p);
        if (n.signum() == 0) return BigInteger.ZERO;
        var last = p.subtract(BigInteger.ONE);
        var half = last.shiftRight(1);
        if (!n.modPow(half, p).equals(BigInteger.ONE)) return null;
        int s = last.getLowestSetBit(); // p - 1 = q * 2^s with q odd
        var q = last.shiftRight(s);
        var z = BigInteger.TWO;
        while (!z.modPow(half, p).equals(last)) z = z.add(BigInteger.ONE); // the smallest non-residue
        int m = s;
        BigInteger c = z.modPow(q, p), t = n.modPow(q, p), r = n.modPow(q.add(BigInteger.ONE).shiftRight(1), p);
        while (!t.equals(BigInteger.ONE)) {
            int i = 0;
            for (var t2 = t; !t2.equals(BigInteger.ONE); t2 = t2.multiply(t2).mod(p)) i++;
            var b = c.modPow(BigInteger.ONE.shiftLeft(m - i - 1), p);
            m = i;
            c = b.multiply(b).mod(p);
            t = t.multiply(c).mod(p);
            r = r.multiply(b).mod(p);
        }
        return r;
    }

    /** A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a non-zero square. */
    public static Point randomPoint(Lib.Rng rng, BigInteger b) {
        while (true) {
            var x = BigMath.randBelow(rng, P);
            var y = sqrtMod(x.pow(3).add(A.multiply(x)).add(b), P);
            if (y != null && y.signum() != 0) return new Point(x, y);
        }
    }
}
