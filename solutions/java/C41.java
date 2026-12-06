import java.math.BigInteger;
import java.util.HashSet;
import java.util.Set;

/**
 * Challenge 41 — Implement unpadded message recovery oracle.
 *
 * Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
 * by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
 */
public final class C41 {
    static final String MESSAGE = "{ time: 1356304276, social: '555-55-5555' }";

    /** Decrypts anything once; remembers hashes of what it has already seen. */
    static final class Server {
        private final BigMath.RsaKey key;
        private final Set<String> seen = new HashSet<>();

        Server(BigMath.RsaKey key) {
            this.key = key;
        }

        BigInteger decrypt(BigInteger c) {
            if (!seen.add(Lib.hex(Hashes.sha1(BigMath.toBytes(c))))) throw new IllegalArgumentException("replay");
            return BigMath.rsaDecrypt(key, c);
        }
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(41);
        var key = BigMath.rsaKeygen(rng);
        BigInteger n = key.n(), e = key.e();
        var server = new Server(key);
        var c = BigMath.fromBytes(Lib.bytes(MESSAGE)).modPow(e, n);
        server.decrypt(c); // the legitimate user already sent it

        boolean rejected = false;
        try {
            server.decrypt(c);
        } catch (IllegalArgumentException replay) {
            rejected = true;
        }

        var s = BigInteger.TWO.add(BigMath.randBelow(rng, n.subtract(BigInteger.TWO)));
        var cBlinded = s.modPow(e, n).multiply(c).mod(n);
        var pBlinded = server.decrypt(cBlinded);
        var recovered = Lib.text(BigMath.toBytes(pBlinded.multiply(BigMath.invmod(s, n)).mod(n)));

        return new Lib.Result(recovered, Lib.obj(
            "n", BigMath.hexnum(n), "e", e.intValueExact(), "c", BigMath.hexnum(c),
            "replay_rejected", rejected,
            "s", BigMath.hexnum(s),
            "c_blinded", BigMath.hexnum(cBlinded),
            "p_blinded", BigMath.hexnum(pBlinded),
            "recovered", recovered));
    }
}
