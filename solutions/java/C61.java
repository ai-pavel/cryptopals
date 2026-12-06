import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;

/**
 * Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).
 *
 * A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
 * anyone can construct a different public key under which someone else's signature verifies:
 * in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
 */
public final class C61 {
    static final String MESSAGE = "I, Alice, wrote this";
    static final byte[] ASN1_SHA1 = Lib.unhex("3021300906052b0e03021a05000414");
    /** Odd numbers below 2000 with no divisor among 3, 5, ..., 43: the primes from 3 on. */
    static final int[] SMALL_PRIMES = IntStream.iterate(3, n -> n < 2000, n -> n + 2)
        .filter(n -> IntStream.iterate(3, d -> d < 45 && d < n, d -> d + 2).allMatch(d -> n % d != 0))
        .toArray();
    static final int PRIME_BITS = 260;
    static final BigInteger N = Ec.N;

    record Signature(BigInteger r, BigInteger s) {}

    /** A prime p = 2 * (product of distinct small primes) + 1, the small primes, and the candidates tried. */
    record SmoothPrime(BigInteger p, List<Integer> factors, int tries) {}

    static BigInteger digest(byte[] message) {
        return BigMath.fromBytes(BigMath.sha256(message)).mod(N);
    }

    static Signature ecdsaSign(byte[] message, BigInteger d, BigInteger k) {
        var r = Ec.mul(k, Ec.G).x().mod(N);
        return new Signature(r, digest(message).add(d.multiply(r)).multiply(BigMath.invmod(k, N)).mod(N));
    }

    static boolean ecdsaVerify(byte[] message, Signature sig, Ec.Point publicKey, Ec.Point base) {
        var w = BigMath.invmod(sig.s(), N);
        var u1 = digest(message).multiply(w).mod(N);
        var u2 = sig.r().multiply(w).mod(N);
        var point = Ec.add(Ec.mul(u1, base), Ec.mul(u2, publicKey));
        return point != null && point.x().mod(N).equals(sig.r());
    }

    /** PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest. */
    static BigInteger pad(byte[] message, int size) {
        var tail = Lib.concat(new byte[1], ASN1_SHA1, Hashes.sha1(message));
        var filler = new byte[size - 2 - tail.length];
        Arrays.fill(filler, (byte) 0xff);
        return BigMath.fromBytes(Lib.concat(new byte[] {0, 1}, filler, tail));
    }

    /** A smooth prime (see SmoothPrime) for which every number in `roots` is a primitive root. */
    static SmoothPrime smoothPrime(Lib.Rng rng, Set<Integer> banned, List<BigInteger> roots) {
        for (int tries = 1;; tries++) {
            var chosen = new ArrayList<Integer>();
            var product = BigInteger.TWO;
            while (product.bitLength() < PRIME_BITS) {
                int f = SMALL_PRIMES[rng.randint(0, SMALL_PRIMES.length - 1)];
                if (!chosen.contains(f) && !banned.contains(f)) {
                    chosen.add(f);
                    product = product.multiply(BigInteger.valueOf(f));
                }
            }
            var p = product.add(BigInteger.ONE);
            if (!BigMath.isProbablePrime(p)) continue;
            var factors = withTwo(chosen);
            var order = product; // p - 1
            boolean primitive = roots.stream().allMatch(g -> factors.stream()
                .noneMatch(f -> g.modPow(order.divide(BigInteger.valueOf(f)), p).equals(BigInteger.ONE)));
            if (primitive) return new SmoothPrime(p, chosen.stream().sorted().toList(), tries);
        }
    }

    /** The prime factors of p - 1: 2 and then the chosen small primes. */
    static List<Integer> withTwo(List<Integer> factors) {
        var out = new ArrayList<>(List.of(2));
        out.addAll(factors);
        return out;
    }

    /** Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time. */
    static BigInteger dlogSmooth(BigInteger g, BigInteger y, BigInteger p, List<Integer> factors) {
        var residues = new ArrayList<BigInteger>();
        var moduli = factors.stream().map(BigInteger::valueOf).toList();
        for (var f : moduli) {
            var cofactor = p.subtract(BigInteger.ONE).divide(f);
            BigInteger gf = g.modPow(cofactor, p), yf = y.modPow(cofactor, p); // both now live in the subgroup of order f
            int e = 0;
            for (var cur = BigInteger.ONE; !cur.equals(yf); cur = cur.multiply(gf).mod(p)) e++;
            residues.add(BigInteger.valueOf(e));
        }
        return Subgroup.crt(residues, moduli).x();
    }

    static BigInteger randomScalar(Lib.Rng rng) {
        return BigInteger.ONE.add(BigMath.randBelow(rng, N.subtract(BigInteger.ONE)));
    }

    static List<String> hexPoint(Ec.Point point) {
        return List.of(BigMath.hexnum(point.x()), BigMath.hexnum(point.y()));
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(61);
        var message = Lib.bytes(MESSAGE);

        // --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
        var d = randomScalar(rng);
        var qAlice = Ec.mul(d, Ec.G);
        var sig = ecdsaSign(message, d, randomScalar(rng));
        var dEve = randomScalar(rng);
        var w = BigMath.invmod(sig.s(), N);
        BigInteger u1 = digest(message).multiply(w).mod(N), u2 = sig.r().multiply(w).mod(N);
        var bigR = Ec.add(Ec.mul(u1, Ec.G), Ec.mul(u2, qAlice)); // the point the verifier reconstructs
        var gEve = Ec.mul(BigMath.invmod(u1.add(u2.multiply(dEve)).mod(N), N), bigR);
        var qEve = Ec.mul(dEve, gEve);
        boolean ecdsaForged = ecdsaVerify(message, sig, qEve, gEve);
        var ecdsa = Lib.obj(
            "r", BigMath.hexnum(sig.r()), "s", BigMath.hexnum(sig.s()),
            "alice_key", hexPoint(qAlice),
            "eve_base", hexPoint(gEve),
            "eve_key", hexPoint(qEve),
            "alice_verifies", ecdsaVerify(message, sig, qAlice, Ec.G),
            "eve_verifies", ecdsaForged,
            "eve_base_has_order_n", Ec.mul(N, gEve) == null,
            "keys_differ", !qEve.equals(qAlice));

        // --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
        var key = BigMath.rsaKeygen(rng);
        var padded = pad(message, (key.n().bitLength() + 7) / 8);
        var signature = padded.modPow(key.d(), key.n());
        var roots = List.of(signature, padded);
        var p = smoothPrime(rng, Set.of(), roots);
        var q = smoothPrime(rng, Set.copyOf(p.factors()), roots);
        var ep = dlogSmooth(signature, padded, p.p(), withTwo(p.factors()));
        var eq = dlogSmooth(signature, padded, q.p(), withTwo(q.factors()));
        BigInteger pOrder = p.p().subtract(BigInteger.ONE), qOrder = q.p().subtract(BigInteger.ONE);
        var qHalf = qOrder.shiftRight(1); // p-1 and q-1 share only the factor 2
        var eEve = Subgroup.crt(List.of(ep, eq.mod(qHalf)), List.of(pOrder, qHalf)).x();
        var nEve = p.p().multiply(q.p());
        boolean rsaForged = signature.modPow(eEve, nEve).equals(padded);
        var dEveRsa = BigMath.invmod(eEve, pOrder.multiply(qOrder));
        var rsa = Lib.obj(
            "alice_n", BigMath.hexnum(key.n()),
            "signature", BigMath.hexnum(signature),
            "alice_verifies", signature.modPow(key.e(), key.n()).equals(padded),
            "p", BigMath.hexnum(p.p()), "q", BigMath.hexnum(q.p()),
            "p_factors", p.factors(), "q_factors", q.factors(),
            "candidates_tried", p.tries() + q.tries(),
            "eve_e", BigMath.hexnum(eEve), "eve_n", BigMath.hexnum(nEve),
            "eve_n_larger", nEve.compareTo(key.n()) > 0,
            "eve_verifies", rsaForged,
            "eve_has_private_key", padded.modPow(eEve, nEve).modPow(dEveRsa, nEve).equals(padded));

        int forged = (ecdsaForged ? 1 : 0) + (rsaForged ? 1 : 0);
        return new Lib.Result(forged + "/2", Lib.obj("message", MESSAGE, "ecdsa", ecdsa, "rsa", rsa));
    }
}
