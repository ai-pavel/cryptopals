import java.math.BigInteger;
import java.util.Arrays;

/**
 * A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.
 *
 * Nothing goes over a network: the parties are objects and the attacker sits between their calls.
 */
public final class Dh {
    private Dh() {}

    public static byte[] sessionKey(BigInteger s) {
        return Arrays.copyOf(Hashes.sha1(BigMath.toBytes(s)), 16);
    }

    /** AES-CBC under the key derived from s, with a fresh IV appended. */
    public static byte[] seal(Lib.Rng rng, BigInteger s, byte[] message) {
        var iv = rng.bytes(16);
        return Lib.concat(Lib.cbcEncrypt(sessionKey(s), iv, Lib.pkcs7Pad(message)), iv);
    }

    /** Decrypts a packet; throws IllegalArgumentException if the key is wrong (the padding will be invalid). */
    public static byte[] openSealed(BigInteger s, byte[] packet) {
        int n = packet.length - 16;
        var iv = Arrays.copyOfRange(packet, n, packet.length);
        return Lib.pkcs7Unpad(Lib.cbcDecrypt(sessionKey(s), iv, Arrays.copyOf(packet, n)));
    }

    public static final class Party {
        private final Lib.Rng rng;
        private BigInteger p, secret, s;

        public Party(Lib.Rng rng) {
            this.rng = rng;
        }

        public BigInteger keygen(BigInteger p, BigInteger g) {
            this.p = p;
            secret = BigMath.randBelow(rng, p);
            return g.modPow(secret, p);
        }

        public void finish(BigInteger otherPublic) {
            s = otherPublic.modPow(secret, p);
        }

        /** The shared secret, available after finish(). */
        public BigInteger s() {
            return s;
        }
    }
}
