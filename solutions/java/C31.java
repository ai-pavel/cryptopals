/**
 * Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.
 *
 * The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
 * one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
 */
public final class C31 {
    static final String FILE = "foo";
    static final int DELAY_US = 50_000;

    public static Lib.Result solve() {
        var server = new Timing.Server(31, DELAY_US, Lib.bytes(FILE));
        var attack = Timing.attack(server, 1);
        var signature = Lib.hex(attack.signature());
        boolean ok = server.request(attack.signature()).ok();
        return new Lib.Result(signature, Lib.obj(
            "file", FILE,
            "delay_us", DELAY_US,
            "rounds", 1,
            "steps", attack.steps(),
            "requests", server.requests,
            "signature", signature,
            "accepted", ok,
            // What the same attack would cost against a real server that really sleeps.
            "real_time_s", server.clockUs / 1_000_000));
    }
}
