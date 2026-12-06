/**
 * Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.
 *
 * With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
 * not enough. Repeating each measurement and comparing the totals averages the noise away.
 */
public final class C32 {
    static final String FILE = "foo";
    static final int DELAY_US = 500;
    static final int ROUNDS = 80;

    public static Lib.Result solve() {
        // First show that the challenge 31 method (a single measurement) now fails.
        var naiveServer = new Timing.Server(32, DELAY_US, Lib.bytes(FILE));
        var naive = Timing.attack(naiveServer, 1).signature();
        boolean naiveOk = naiveServer.request(naive).ok();
        int naivePrefix = 0;
        while (naivePrefix < 20 && naive[naivePrefix] == naiveServer.expected[naivePrefix]) naivePrefix++;

        var server = new Timing.Server(32, DELAY_US, Lib.bytes(FILE));
        var attack = Timing.attack(server, ROUNDS);
        var signature = Lib.hex(attack.signature());
        boolean ok = server.request(attack.signature()).ok();
        return new Lib.Result(signature, Lib.obj(
            "file", FILE,
            "delay_us", DELAY_US,
            "jitter_us", Timing.JITTER_US,
            "naive", Lib.obj("rounds", 1, "accepted", naiveOk, "correct_bytes", naivePrefix),
            "rounds", ROUNDS,
            "steps", attack.steps(),
            "requests", server.requests,
            "real_time_s", server.clockUs / 1_000_000,
            "signature", signature,
            "accepted", ok));
    }
}
