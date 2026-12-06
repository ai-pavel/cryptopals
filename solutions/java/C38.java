import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 38 — Offline dictionary attack on simplified SRP.
 *
 * Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
 * b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
 */
public final class C38 {
    static final BigInteger N = BigMath.NIST_P, G = BigMath.NIST_G;

    public static Lib.Result solve() {
        var rng = new Lib.Rng(38);
        var words = Lib.readLines("data/38.txt");
        var password = words.get(rng.randint(0, words.size() - 1)); // the victim's secret

        // The client talks to what it believes is the server.
        var a = BigMath.randBelow(rng, N);
        var bigA = G.modPow(a, N);
        // The attacker answers with values of its own choosing.
        var salt = rng.bytes(16);
        var b = BigMath.randBelow(rng, N);
        var bigB = G.modPow(b, N);
        var u = BigMath.fromBytes(rng.bytes(16));
        // The client computes its proof from the password.
        var x = Srp.hashInt(salt, Lib.bytes(password));
        var proof = Srp.proof(bigB.modPow(a.add(u.multiply(x)), N), salt);

        // Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
        var steps = new ArrayList<Map<String, Object>>();
        var found = "";
        for (var word : words) {
            var guess = Srp.hashInt(salt, Lib.bytes(word));
            var s = bigA.multiply(G.modPow(guess.multiply(u), N)).modPow(b, N);
            boolean hit = Arrays.equals(Srp.proof(s, salt), proof);
            steps.add(Lib.obj("word", word, "match", hit));
            if (hit) {
                found = word;
                break;
            }
        }

        return new Lib.Result(found, Lib.obj(
            "dictionary_size", words.size(),
            "A", BigMath.hexnum(bigA),
            "B", BigMath.hexnum(bigB),
            "u", BigMath.hexnum(u),
            "salt", Lib.hex(salt),
            "proof", Lib.hex(proof),
            "steps", steps,
            "password", found,
            "correct", found.equals(password)));
    }
}
