import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

/**
 * Challenge 44 — DSA nonce recovery from repeated nonce.
 *
 * r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
 * two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
 */
public final class C44 {
    static final BigInteger Y = new BigInteger(
        "2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519"
            + "b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d"
            + "83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821",
        16);
    static final String EXPECTED_FINGERPRINT = "ca8f6f7c66fa362d40760d135b763eb8527d3d52";

    /** One signed message from the file; m is its SHA-1 as a number. */
    record Signed(String msg, Dsa.Signature sig, BigInteger m) {}

    /** The file repeats four lines: msg, s and r (decimal), m (hex). Messages keep their trailing space. */
    static List<Signed> readSignatures(String path) {
        var items = new ArrayList<Signed>();
        var cur = new HashMap<String, String>();
        try {
            for (var line : Files.readAllLines(Path.of(path))) {
                var field = line.split(": ", 2);
                if (field.length < 2) continue;
                cur.put(field[0], field[1]);
                if (field[0].equals("m")) {
                    var sig = new Dsa.Signature(new BigInteger(cur.get("r")), new BigInteger(cur.get("s")));
                    items.add(new Signed(cur.get("msg"), sig, new BigInteger(field[1], 16)));
                    cur.clear();
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return items;
    }

    public static Lib.Result solve() {
        var sigs = readSignatures("data/44.txt");

        // Group signatures by r; any group with two members shares a nonce.
        var firstWithR = new HashMap<BigInteger, Integer>();
        var pairs = new ArrayList<List<Integer>>();
        for (int i = 0; i < sigs.size(); i++) {
            var first = firstWithR.putIfAbsent(sigs.get(i).sig().r(), i);
            if (first != null) pairs.add(List.of(first, i));
        }

        var used = pairs.get(0);
        Signed a = sigs.get(used.get(0)), b = sigs.get(used.get(1));
        var sDiff = a.sig().s().subtract(b.sig().s()).mod(Dsa.Q);
        var k = a.m().subtract(b.m()).multiply(BigMath.invmod(sDiff, Dsa.Q)).mod(Dsa.Q);
        var x = Dsa.keyFromNonce(a.m(), a.sig(), k);
        var fingerprint = Dsa.fingerprint(x);

        var signatures = sigs.stream()
            .map(s -> Lib.obj("msg", s.msg(), "r", BigMath.hexnum(s.sig().r()), "s", BigMath.hexnum(s.sig().s()),
                "m", BigMath.hexnum(s.m())))
            .toList();
        return new Lib.Result(fingerprint, Lib.obj(
            "signatures", signatures,
            "pairs", pairs,
            "used", used,
            "k", BigMath.hexnum(k),
            "x", BigMath.hexnum(x),
            "public_key_matches", Dsa.G.modPow(x, Dsa.P).equals(Y),
            "fingerprint", fingerprint,
            "fingerprint_ok", fingerprint.equals(EXPECTED_FINGERPRINT)));
    }
}
