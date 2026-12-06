import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Challenge 37 — Break SRP with a zero key.
 *
 * The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
 * S is 0 no matter what the password is, so the client can compute the proof without knowing it.
 */
public final class C37 {
    static final byte[] PASSWORD = Lib.bytes("correct horse battery staple");

    public static Lib.Result solve() {
        var rng = new Lib.Rng(37);
        var server = new Srp.Server(rng, PASSWORD);
        var keys = new LinkedHashMap<String, BigInteger>();
        keys.put("0", BigInteger.ZERO);
        keys.put("N", Srp.N);
        keys.put("2N", Srp.N.shiftLeft(1));

        var cases = new ArrayList<Map<String, Object>>();
        int accepted = 0;
        for (var entry : keys.entrySet()) {
            var salt = server.hello(entry.getValue()).salt();
            var proof = Srp.proof(BigInteger.ZERO, salt); // we know S will be 0
            boolean ok = server.check(proof);
            if (ok) accepted++;
            cases.add(Lib.obj("A", entry.getKey(), "server_s", BigMath.hexnum(server.s()),
                "proof", Lib.hex(proof), "ok", ok));
        }
        return new Lib.Result(accepted + "/" + cases.size(), Lib.obj("cases", cases));
    }
}
