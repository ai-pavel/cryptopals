import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Challenge 46 — RSA parity oracle.
 *
 * The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
 * ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
 */
public final class C46 {
    static final byte[] SECRET = Base64.getDecoder().decode(
        "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==");
    static final int KEEP_EVERY = 8; // the trace keeps every 8th of the 1024 steps

    public static Lib.Result solve() {
        var key = BigMath.rsaKeygen(new Lib.Rng(46), 512);
        BigInteger n = key.n(), e = key.e();
        Predicate<BigInteger> isEven = c -> !BigMath.rsaDecrypt(key, c).testBit(0);

        var c = BigMath.fromBytes(SECRET).modPow(e, n);
        var twice = BigInteger.TWO.modPow(e, n);

        // The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
        // Only hi is needed for the answer: an even reply lowers it, an odd one raises lo instead.
        var hi = BigInteger.ONE;
        int bits = n.bitLength();
        var steps = new ArrayList<Map<String, Object>>();
        for (int i = 1; i <= bits; i++) {
            c = c.multiply(twice).mod(n);
            boolean even = isEven.test(c);
            hi = hi.shiftLeft(1);
            if (even) hi = hi.subtract(BigInteger.ONE); // no wrap: the plaintext is in the lower half
            if (i % KEEP_EVERY == 0 || i == bits) {
                var upper = n.multiply(hi).shiftRight(i);
                steps.add(Lib.obj("i", i, "even", even, "upper", Lib.hex(BigMath.toBytes(upper))));
            }
        }

        var recovered = BigMath.toBytes(n.multiply(hi).shiftRight(bits));
        return new Lib.Result(Lib.text(recovered), Lib.obj(
            "bits", bits,
            "queries", bits,
            "keep_every", KEEP_EVERY,
            "steps", steps,
            "recovered", Lib.text(recovered),
            "correct", Arrays.equals(recovered, SECRET)));
    }
}
