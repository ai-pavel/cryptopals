import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.
 *
 * Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
 */
public final class Subgroup {
    private Subgroup() {}

    public static final byte[] MESSAGE = Lib.bytes("crazy flamboyant for the rap enjoyment");

    /** The result of the Chinese Remainder Theorem: x modulo m. */
    public record Crt(BigInteger x, BigInteger m) {}

    /** What confinement learned: the secret modulo m, and one trace row per small factor. */
    public record Confined(BigInteger x, BigInteger m, List<Map<String, Object>> steps) {}

    /** A successful kangaroo hunt: the index and the cost of finding it. */
    public record Run(BigInteger index, int k, long tameSteps, long wildSteps) {}

    /** Primes below 2^16 that divide n exactly once (repeated factors are skipped). */
    public static List<Integer> smallFactors(BigInteger n) {
        var out = new ArrayList<Integer>();
        for (int d = 2; d < 1 << 16; d++) {
            var divisor = BigInteger.valueOf(d);
            int count = 0;
            for (var qr = n.divideAndRemainder(divisor); qr[1].signum() == 0; qr = n.divideAndRemainder(divisor)) {
                n = qr[0];
                count++;
            }
            if (count == 1) out.add(d);
        }
        return out;
    }

    /** Combines x = r_i (mod m_i) for pairwise coprime moduli into x mod (product of m_i). */
    public static Crt crt(List<BigInteger> residues, List<BigInteger> moduli) {
        BigInteger x = BigInteger.ZERO, m = BigInteger.ONE;
        for (int i = 0; i < moduli.size(); i++) {
            var mod = moduli.get(i);
            // shift x by a multiple of m to fix it mod `mod`
            x = x.add(m.multiply(residues.get(i).subtract(x).multiply(BigMath.invmod(m, mod)).mod(mod)));
            m = m.multiply(mod);
        }
        return new Crt(x.mod(m), m);
    }

    public static byte[] mac(BigInteger key, byte[] message) {
        return BigMath.hmacSha256(BigMath.toBytes(key), message);
    }

    /** Completes a key agreement with whatever public key he is given — he never checks its order. */
    public static final class Bob {
        private final BigInteger p;
        public final BigInteger secret;
        public final BigInteger publicKey;
        public int queries;

        public Bob(Lib.Rng rng, BigInteger p, BigInteger g, BigInteger q) {
            this.p = p;
            secret = BigMath.randBelow(rng, q);
            publicKey = g.modPow(secret, p);
        }

        /** The MAC of MESSAGE under the shared secret h^secret. */
        public byte[] respond(BigInteger h) {
            queries++;
            return mac(h.modPow(secret, p), MESSAGE);
        }
    }

    /**
     * Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.
     *
     * If the factors run out first, the product is smaller.
     */
    public static Confined confine(Lib.Rng rng, Bob bob, BigInteger p, List<Integer> factors, BigInteger enough) {
        var residues = new ArrayList<BigInteger>();
        var moduli = new ArrayList<BigInteger>();
        var steps = new ArrayList<Map<String, Object>>();
        var product = BigInteger.ONE;
        var pMinus1 = p.subtract(BigInteger.ONE);
        for (int r : factors) {
            if (product.compareTo(enough) > 0) break;
            var order = BigInteger.valueOf(r);
            var h = BigInteger.ONE;
            while (h.equals(BigInteger.ONE)) { // an element of order r
                h = BigInteger.ONE.add(BigMath.randBelow(rng, pMinus1)).modPow(pMinus1.divide(order), p);
            }
            var tag = bob.respond(h);
            var k = BigInteger.ONE;
            int residue = 0;
            while (!Arrays.equals(mac(k, MESSAGE), tag)) { // only r values are possible for h^x
                k = k.multiply(h).mod(p);
                residue++;
            }
            residues.add(BigInteger.valueOf(residue));
            moduli.add(order);
            product = product.multiply(order);
            steps.add(Lib.obj("r", r, "residue", residue, "tries", residue + 1));
        }
        var combined = crt(residues, moduli);
        return new Confined(combined.x(), combined.m(), steps);
    }

    /** Integer square root (floor) by Newton's method. */
    public static BigInteger isqrt(BigInteger n) {
        if (n.compareTo(BigInteger.TWO) < 0) return n;
        var x = BigInteger.ONE.shiftLeft((n.bitLength() + 1) / 2);
        while (true) {
            var y = x.add(n.divide(x)).shiftRight(1);
            if (y.compareTo(x) >= 0) return x;
            x = y;
        }
    }

    /**
     * Finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.
     *
     * A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
     * Both jump by 2^(position mod k), so once their paths meet they stay together.
     */
    public static Run kangaroo(BigInteger p, BigInteger g, BigInteger y, BigInteger a, BigInteger b) {
        long width = b.subtract(a).longValueExact(); // a wider interval could not be searched anyway
        long halfRoot = isqrt(b.subtract(a)).longValueExact() / 2;
        int k = 1;
        while (((1L << k) - 1) / k < halfRoot) k++; // mean jump of about half the square root
        var field = new Montgomery(p);
        for (;; k++) { // each retry changes the jumps: the wild one jumped past the trap
            var jumps = new int[k][];
            for (int i = 0; i < k; i++) jumps[i] = field.lift(g.modPow(BigInteger.ONE.shiftLeft(i), p));
            long n = 4 * ((1L << k) - 1) / k; // the tame kangaroo makes four times the mean jump size in steps
            long xt = 0;
            var yt = field.limbs(g.modPow(b, p));
            for (long i = 0; i < n; i++) {
                int j = residue(yt, k);
                xt += 1L << j;
                field.multiply(yt, jumps[j]);
            }
            long xw = 0, wild = 0;
            var yw = field.limbs(y);
            while (xw < width + xt) {
                int j = residue(yw, k);
                xw += 1L << j;
                field.multiply(yw, jumps[j]);
                wild++;
                if (Arrays.equals(yw, yt)) return new Run(b.add(BigInteger.valueOf(xt - xw)), k, n, wild);
            }
        }
    }

    /** A number given as little-endian 32-bit limbs, reduced modulo a small k. */
    private static int residue(int[] limbs, int k) {
        long r = 0;
        for (int i = limbs.length - 1; i >= 0; i--) r = (r << 32 | limbs[i] & MASK) % k;
        return (int) r;
    }

    private static final long MASK = 0xFFFFFFFFL;

    /**
     * Fast multiplication modulo an odd p for the kangaroo's inner loop, on little-endian 32-bit limbs.
     *
     * Montgomery's method computes a * b / R mod p (R = 2^(32 * limbs)) without any division. With the
     * jump stored as jump * R, the result is the plain product, so positions never leave the normal form.
     */
    private static final class Montgomery {
        private final BigInteger modulus;
        private final int[] p;
        private final long negInv; // -1/p modulo 2^32
        private final int[] t;     // scratch space for one multiplication

        Montgomery(BigInteger modulus) {
            this.modulus = modulus;
            p = new int[(modulus.bitLength() + 31) / 32];
            for (int i = 0; i < p.length; i++) p[i] = modulus.shiftRight(32 * i).intValue();
            int inv = 1;
            for (int i = 0; i < 5; i++) inv *= 2 - p[0] * inv; // Newton's iteration doubles the correct bits
            negInv = -inv & MASK;
            t = new int[p.length + 2];
        }

        /** The limbs of v, which must be below p. */
        int[] limbs(BigInteger v) {
            var out = new int[p.length];
            for (int i = 0; i < out.length; i++) out[i] = v.shiftRight(32 * i).intValue();
            return out;
        }

        /** The limbs of v * R mod p. */
        int[] lift(BigInteger v) {
            return limbs(v.shiftLeft(32 * p.length).mod(modulus));
        }

        /** Replaces a with a * b / R mod p, fully reduced. */
        void multiply(int[] a, int[] b) {
            int n = p.length;
            Arrays.fill(t, 0);
            for (int i = 0; i < n; i++) {
                long ai = a[i] & MASK, carry = 0;
                for (int j = 0; j < n; j++) { // t += a[i] * b
                    long s = (t[j] & MASK) + ai * (b[j] & MASK) + carry;
                    t[j] = (int) s;
                    carry = s >>> 32;
                }
                long top = (t[n] & MASK) + carry;
                t[n] = (int) top;
                t[n + 1] = (int) (top >>> 32);
                long m = (t[0] & MASK) * negInv & MASK; // t + m * p is divisible by 2^32
                carry = ((t[0] & MASK) + m * (p[0] & MASK)) >>> 32;
                for (int j = 1; j < n; j++) { // t = (t + m * p) / 2^32
                    long s = (t[j] & MASK) + m * (p[j] & MASK) + carry;
                    t[j - 1] = (int) s;
                    carry = s >>> 32;
                }
                top = (t[n] & MASK) + carry;
                t[n - 1] = (int) top;
                t[n] = t[n + 1] + (int) (top >>> 32);
            }
            if (t[n] != 0 || !belowModulus()) { // subtract p once
                long borrow = 0;
                for (int j = 0; j < n; j++) {
                    long s = (t[j] & MASK) - (p[j] & MASK) - borrow;
                    t[j] = (int) s;
                    borrow = s >>> 63;
                }
            }
            System.arraycopy(t, 0, a, 0, n);
        }

        /** True if the low limbs of t hold a number below p. */
        private boolean belowModulus() {
            for (int j = p.length - 1; j >= 0; j--) {
                if (t[j] != p[j]) return Integer.compareUnsigned(t[j], p[j]) < 0;
            }
            return false;
        }
    }
}
