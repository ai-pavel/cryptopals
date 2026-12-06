import java.math.BigInteger;
import java.util.Arrays;

/**
 * Secure Remote Password (SRP), shared by challenges 36 and 37.
 *
 * Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
 * hex digest as a number.
 */
public final class Srp {
    private Srp() {}

    public static final BigInteger N = BigMath.NIST_P, G = BigMath.NIST_G, K = BigMath.THREE;

    /** What the honest client sends (the HMAC) and the secret S it computed. */
    public record Proof(byte[] hmac, BigInteger s) {}

    /** The server's answer to the client's A: the salt and B. */
    public record Hello(byte[] salt, BigInteger bigB) {}

    public static BigInteger hashInt(byte[]... parts) {
        return BigMath.fromBytes(BigMath.sha256(Lib.concat(parts)));
    }

    public static byte[] dec(BigInteger n) {
        return Lib.bytes(n.toString());
    }

    /** The proof both sides derive from S: HMAC-SHA256(SHA256(S), salt). */
    public static byte[] proof(BigInteger s, byte[] salt) {
        return BigMath.hmacSha256(BigMath.sha256(dec(s)), salt);
    }

    /** Stores a salt and a verifier v = g^x, never the password. */
    public static final class Server {
        private final Lib.Rng rng;
        private final byte[] salt;
        private final BigInteger v;
        private BigInteger bigA, b, bigB, s;

        public Server(Lib.Rng rng, byte[] password) {
            this.rng = rng;
            salt = rng.bytes(16);
            v = G.modPow(hashInt(salt, password), N);
        }

        /** Receives A, answers with the salt and B = k*v + g^b. */
        public Hello hello(BigInteger bigA) {
            this.bigA = bigA;
            b = BigMath.randBelow(rng, N);
            bigB = K.multiply(v).add(G.modPow(b, N)).mod(N);
            return new Hello(salt, bigB);
        }

        public boolean check(byte[] proof) {
            var u = hashInt(dec(bigA), dec(bigB));
            s = bigA.multiply(v.modPow(u, N)).modPow(b, N);
            return Arrays.equals(proof(s, salt), proof);
        }

        public BigInteger v() {
            return v;
        }

        /** The secret S the server computed in the last check(). */
        public BigInteger s() {
            return s;
        }
    }

    /** The honest client's side: returns the HMAC it sends and the secret S it computed. */
    public static Proof clientProof(byte[] salt, byte[] password, BigInteger a, BigInteger bigA, BigInteger bigB) {
        var u = hashInt(dec(bigA), dec(bigB));
        var x = hashInt(salt, password);
        var base = bigB.subtract(K.multiply(G.modPow(x, N))).mod(N); // mod keeps the base non-negative
        var s = base.modPow(a.add(u.multiply(x)), N);
        return new Proof(proof(s, salt), s);
    }
}
