import java.util.Map;

/**
 * Challenge 36 — Implement Secure Remote Password (SRP).
 *
 * The server proves nothing about the password it does not already store, and an eavesdropper sees
 * only values that do not allow an offline guess. Both sides must arrive at the same secret S.
 */
public final class C36 {
    static final String EMAIL = "alice@example.com";
    static final byte[] PASSWORD = Lib.bytes("correct horse battery staple");

    static Map<String, Object> login(Lib.Rng rng, Srp.Server server, byte[] password) {
        var a = BigMath.randBelow(rng, Srp.N);
        var bigA = Srp.G.modPow(a, Srp.N);
        var hello = server.hello(bigA);
        var proof = Srp.clientProof(hello.salt(), password, a, bigA, hello.bigB());
        boolean ok = server.check(proof.hmac());
        return Lib.obj("A", BigMath.hexnum(bigA), "B", BigMath.hexnum(hello.bigB()), "salt", Lib.hex(hello.salt()),
            "proof", Lib.hex(proof.hmac()), "client_s", BigMath.hexnum(proof.s()),
            "server_s", BigMath.hexnum(server.s()), "ok", ok);
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(36);
        var server = new Srp.Server(rng, PASSWORD);
        var good = login(rng, server, PASSWORD);
        var bad = login(rng, server, Lib.bytes("wrong password"));
        boolean pass = good.get("ok").equals(true) && bad.get("ok").equals(false);
        return new Lib.Result(pass ? "OK" : "FAIL", Lib.obj(
            "email", EMAIL,
            "verifier", BigMath.hexnum(server.v()),
            "good", good,
            "bad", bad));
    }
}
