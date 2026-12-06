import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA. */
public final class BigMath {
    private BigMath() {}

    /** The 1536-bit MODP group from RFC 3526, as given in challenge 33. */
    public static final BigInteger NIST_P = new BigInteger(
        "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd"
            + "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"
            + "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f"
            + "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff",
        16);
    public static final BigInteger NIST_G = BigInteger.TWO;
    public static final BigInteger THREE = BigInteger.valueOf(3);
    private static final List<BigInteger> SMALL_PRIMES =
        List.of(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37).stream().map(BigInteger::valueOf).toList();

    /** An RSA key with e = 3. */
    public record RsaKey(BigInteger p, BigInteger q, BigInteger n, BigInteger e, BigInteger d) {}

    /** The result of extended Euclid: a*x + b*y = g. */
    public record Egcd(BigInteger g, BigInteger x, BigInteger y) {}

    /** Minimal big-endian bytes; zero is the empty string. */
    public static byte[] toBytes(BigInteger n) {
        var raw = n.toByteArray(); // two's complement: may carry a leading zero sign byte
        return raw[0] == 0 ? Arrays.copyOfRange(raw, 1, raw.length) : raw;
    }

    /** Big-endian bytes left-padded with zeros to `size` bytes: a fixed-width RSA block. */
    public static byte[] toBytes(BigInteger n, int size) {
        var raw = toBytes(n);
        if (raw.length >= size) return raw;
        var out = new byte[size];
        System.arraycopy(raw, 0, out, size - raw.length, raw.length);
        return out;
    }

    public static BigInteger fromBytes(byte[] data) {
        return new BigInteger(1, data);
    }

    /** Numbers travel through the trace as lowercase hex strings without a prefix. */
    public static String hexnum(BigInteger n) {
        return n.toString(16);
    }

    /** A reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n. */
    public static BigInteger randBelow(Lib.Rng rng, BigInteger n) {
        return fromBytes(rng.bytes((n.bitLength() + 7) / 8)).mod(n);
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] hmacSha256(byte[] key, byte[] message) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(message);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Extended Euclid: returns (g, x, y) with a*x + b*y = g = gcd(a, b). */
    public static Egcd egcd(BigInteger a, BigInteger b) {
        BigInteger x0 = BigInteger.ONE, y0 = BigInteger.ZERO, x1 = BigInteger.ZERO, y1 = BigInteger.ONE;
        while (b.signum() != 0) {
            var q = a.divide(b);
            var r = a.subtract(q.multiply(b));
            a = b;
            b = r;
            var x = x0.subtract(q.multiply(x1));
            x0 = x1;
            x1 = x;
            var y = y0.subtract(q.multiply(y1));
            y0 = y1;
            y1 = y;
        }
        return new Egcd(a, x0, y0);
    }

    /** The multiplicative inverse of a modulo m; throws if it does not exist. */
    public static BigInteger invmod(BigInteger a, BigInteger m) {
        var r = egcd(a.mod(m), m);
        if (!r.g().equals(BigInteger.ONE)) throw new ArithmeticException("no inverse");
        return r.x().mod(m);
    }

    /** Miller–Rabin with twelve fixed bases, so every language agrees on the answer. */
    public static boolean isProbablePrime(BigInteger n) {
        if (n.compareTo(BigInteger.TWO) < 0) return false;
        for (var p : SMALL_PRIMES) {
            if (n.mod(p).signum() == 0) return n.equals(p);
        }
        var last = n.subtract(BigInteger.ONE);
        int r = last.getLowestSetBit(); // n - 1 = d * 2^r with d odd
        var d = last.shiftRight(r);
        for (var a : SMALL_PRIMES) {
            if (isWitness(a, d, r, n)) return false;
        }
        return true;
    }

    /** True if the base a proves that n is composite. */
    private static boolean isWitness(BigInteger a, BigInteger d, int r, BigInteger n) {
        var last = n.subtract(BigInteger.ONE);
        var x = a.modPow(d, n);
        if (x.equals(BigInteger.ONE) || x.equals(last)) return false;
        for (int i = 0; i < r - 1; i++) {
            x = x.multiply(x).mod(n);
            if (x.equals(last)) return false;
        }
        return true;
    }

    /** A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1. */
    public static BigInteger genPrime(Lib.Rng rng, int bits) {
        var n = fromBytes(rng.bytes(bits / 8)).setBit(bits - 1).setBit(0);
        while (n.mod(THREE).intValue() != 2 || !isProbablePrime(n)) n = n.add(BigInteger.TWO);
        return n;
    }

    /** RSA key with e = 3 from two `bits`-bit primes. */
    public static RsaKey rsaKeygen(Lib.Rng rng, int bits) {
        BigInteger p = genPrime(rng, bits), q = genPrime(rng, bits);
        var et = p.subtract(BigInteger.ONE).multiply(q.subtract(BigInteger.ONE));
        return new RsaKey(p, q, p.multiply(q), THREE, invmod(THREE, et));
    }

    public static RsaKey rsaKeygen(Lib.Rng rng) {
        return rsaKeygen(rng, 256);
    }

    /** Integer cube root (floor) by binary search. */
    public static BigInteger icbrt(BigInteger n) {
        BigInteger lo = BigInteger.ZERO, hi = BigInteger.ONE.shiftLeft((n.bitLength() + 2) / 3 + 1);
        while (lo.compareTo(hi) < 0) {
            var mid = lo.add(hi).add(BigInteger.ONE).shiftRight(1);
            if (mid.pow(3).compareTo(n) <= 0) lo = mid;
            else hi = mid.subtract(BigInteger.ONE);
        }
        return lo;
    }

    /** c^d mod n computed through the two prime factors (CRT), about four times faster. */
    public static BigInteger rsaDecrypt(RsaKey key, BigInteger c) {
        BigInteger p = key.p(), q = key.q();
        var mp = c.mod(p).modPow(key.d().mod(p.subtract(BigInteger.ONE)), p);
        var mq = c.mod(q).modPow(key.d().mod(q.subtract(BigInteger.ONE)), q);
        return mq.add(q.multiply(mp.subtract(mq).multiply(invmod(q, p)).mod(p))).mod(key.n());
    }

    /** Division rounded towards minus infinity; BigInteger.divide rounds towards zero instead. */
    public static BigInteger floorDiv(BigInteger a, BigInteger b) {
        var qr = a.divideAndRemainder(b);
        boolean inexactNegative = qr[1].signum() != 0 && qr[1].signum() != b.signum();
        return inexactNegative ? qr[0].subtract(BigInteger.ONE) : qr[0];
    }

    /** Division rounded towards plus infinity. */
    public static BigInteger ceilDiv(BigInteger a, BigInteger b) {
        return floorDiv(a.negate(), b).negate();
    }
}
