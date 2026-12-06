import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/** Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48. */
public final class Bb98 {
    private Bb98() {}

    private static final BigInteger ONE = BigInteger.ONE, TWO = BigInteger.TWO, THREE = BigMath.THREE;

    /** A closed range [lo, hi] that may still contain the plaintext. */
    record Interval(BigInteger lo, BigInteger hi) {}

    /** The padded plaintext as a number and one trace entry per round. */
    record Outcome(BigInteger m, List<Map<String, Object>> steps) {}

    /** The server's leak: does the decryption start with 00 02? Also counts the queries. */
    static final class Oracle implements Predicate<BigInteger> {
        private final BigMath.RsaKey key;
        private final BigInteger low, high; // 2B and 3B
        int calls;

        Oracle(BigMath.RsaKey key) {
            int size = (key.n().bitLength() + 7) / 8;
            this.key = key;
            this.low = TWO.shiftLeft(8 * (size - 2));
            this.high = THREE.shiftLeft(8 * (size - 2));
        }

        @Override
        public boolean test(BigInteger c) {
            calls++;
            var m = BigMath.rsaDecrypt(key, c);
            return low.compareTo(m) <= 0 && m.compareTo(high) < 0;
        }
    }

    /** 00 02 [non-zero random bytes] 00 [message], `size` bytes in total. */
    static byte[] pkcs1Pad(Lib.Rng rng, byte[] message, int size) {
        var filler = new byte[size - 3 - message.length];
        for (int i = 0; i < filler.length; ) {
            byte b = rng.bytes(1)[0];
            if (b != 0) filler[i++] = b;
        }
        return Lib.concat(new byte[] {0, 2}, filler, new byte[] {0}, message);
    }

    static Outcome attack(BigInteger n, BigInteger e, BigInteger c, Predicate<BigInteger> conforming) {
        int size = (n.bitLength() + 7) / 8;
        var b = ONE.shiftLeft(8 * (size - 2));
        BigInteger b2 = b.multiply(TWO), b3 = b.multiply(THREE), b3m1 = b3.subtract(ONE);
        Predicate<BigInteger> works = s -> conforming.test(c.multiply(s.modPow(e, n)).mod(n));

        var intervals = List.of(new Interval(b2, b3m1));
        var steps = new ArrayList<Map<String, Object>>();
        var s = BigInteger.ZERO;
        for (int i = 1; ; i++) {
            String phase;
            if (i == 1) { // step 2a: the first multiplier, from n / 3B up
                phase = "2a";
                s = BigMath.ceilDiv(n, b3);
                while (!works.test(s)) s = s.add(ONE);
            } else if (intervals.size() > 1) { // step 2b: several intervals left, keep counting up
                phase = "2b";
                s = s.add(ONE);
                while (!works.test(s)) s = s.add(ONE);
            } else { // step 2c: one interval, jump straight to good candidates
                phase = "2c";
                BigInteger lo = intervals.get(0).lo(), hi = intervals.get(0).hi();
                var r = BigMath.ceilDiv(TWO.multiply(hi.multiply(s).subtract(b2)), n);
                for (boolean found = false; !found; r = r.add(ONE)) {
                    s = BigMath.ceilDiv(b2.add(r.multiply(n)), hi);
                    var last = BigMath.floorDiv(b3m1.add(r.multiply(n)), lo);
                    while (s.compareTo(last) <= 0 && !(found = works.test(s))) s = s.add(ONE);
                }
            }

            // Step 3: every interval is narrowed by what the new multiplier tells us.
            var merged = new ArrayList<Interval>();
            for (var iv : intervals) {
                var rMin = BigMath.ceilDiv(iv.lo().multiply(s).subtract(b3).add(ONE), n);
                var rMax = BigMath.floorDiv(iv.hi().multiply(s).subtract(b2), n);
                for (var r = rMin; r.compareTo(rMax) <= 0; r = r.add(ONE)) {
                    var newLo = iv.lo().max(BigMath.ceilDiv(b2.add(r.multiply(n)), s));
                    var newHi = iv.hi().min(BigMath.floorDiv(b3m1.add(r.multiply(n)), s));
                    if (newLo.compareTo(newHi) <= 0) merged.add(new Interval(newLo, newHi));
                }
            }
            merged.sort(Comparator.comparing(Interval::lo).thenComparing(Interval::hi));
            var union = new ArrayList<Interval>(); // union of overlapping intervals
            for (var iv : merged) {
                var prev = union.isEmpty() ? null : union.get(union.size() - 1);
                if (prev != null && iv.lo().compareTo(prev.hi().add(ONE)) <= 0) {
                    union.set(union.size() - 1, new Interval(prev.lo(), prev.hi().max(iv.hi())));
                } else {
                    union.add(iv);
                }
            }
            intervals = union;

            var width = intervals.stream().map(iv -> iv.hi().subtract(iv.lo())).reduce(BigInteger.ZERO, BigInteger::add);
            steps.add(Lib.obj("round", i, "phase", phase, "s_bits", s.bitLength(),
                "intervals", intervals.size(), "width_bits", width.bitLength()));
            var first = intervals.get(0);
            if (intervals.size() == 1 && first.lo().equals(first.hi())) return new Outcome(first.lo(), steps);
        }
    }

    static byte[] unpad(byte[] block) {
        int i = 2;
        while (block[i] != 0) i++;
        return Arrays.copyOfRange(block, i + 1, block.length);
    }

    public static Lib.Result run(int seed, int primeBits, String message) {
        var rng = new Lib.Rng(seed);
        var key = BigMath.rsaKeygen(rng, primeBits);
        BigInteger n = key.n(), e = key.e();
        int size = (n.bitLength() + 7) / 8;
        var padded = pkcs1Pad(rng, Lib.bytes(message), size);
        var c = BigMath.fromBytes(padded).modPow(e, n);

        var oracle = new Oracle(key);
        var outcome = attack(n, e, c, oracle);
        var block = BigMath.toBytes(outcome.m(), size);
        var text = Lib.text(unpad(block));
        var steps = outcome.steps();
        return new Lib.Result(text, Lib.obj(
            "modulus_bits", n.bitLength(),
            "padded", Lib.hex(padded),
            "steps", steps,
            "rounds", steps.size(),
            "queries", oracle.calls,
            "max_intervals", steps.stream().mapToInt(step -> (Integer) step.get("intervals")).max().orElseThrow(),
            "recovered_block", Lib.hex(block),
            "message", text,
            "correct", Arrays.equals(block, padded)));
    }
}
