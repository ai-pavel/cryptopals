import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * A simulated server with a timing leak, shared by challenges 31 and 32.
 *
 * Instead of a real web server and real sleeping, the server reports how long the request "took" on
 * a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code is
 * the same as against a real server, but the run is instant and identical in every language.
 */
public final class Timing {
    private Timing() {}

    static final int BASE_US = 1000;   // fixed cost of a request, microseconds
    static final int JITTER_US = 2000; // network and scheduling noise: uniform 0..JITTER_US

    /** What the client sees: the HTTP status and how long the answer took. */
    public record Reply(boolean ok, int elapsedUs) {}

    /** The attack's result: the recovered signature and one trace step per byte. */
    public record Attack(byte[] signature, List<Map<String, Object>> steps) {}

    public static final class Server {
        private final Lib.Rng rng;
        private final int delayUs;
        final byte[] expected; // the valid signature, never sent to the client
        int requests = 0;
        long clockUs = 0;      // total virtual time spent waiting for answers

        public Server(int seed, int delayUs, byte[] file) {
            this.rng = new Lib.Rng(seed);
            this.delayUs = delayUs;
            this.expected = Hashes.hmacSha1(rng.bytes(16), file);
        }

        /** Answers one request. The comparison stops at the first wrong byte. */
        public Reply request(byte[] signature) {
            requests++;
            int elapsed = BASE_US + rng.randint(0, JITTER_US);
            boolean ok = true;
            for (int i = 0; i < Math.min(expected.length, signature.length); i++) {
                elapsed += delayUs; // the "sleep" after each byte comparison
                if (expected[i] != signature[i]) {
                    ok = false;
                    break;
                }
            }
            clockUs += elapsed;
            return new Reply(ok, elapsed);
        }
    }

    /**
     * Recovers the signature byte by byte: the right byte makes the request slower.
     *
     * Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
     * says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
     */
    public static Attack attack(Server server, int rounds) {
        var known = new byte[20];
        var steps = new ArrayList<Map<String, Object>>();
        for (int pos = 0; pos < 20; pos++) {
            var totals = new long[256];
            int accepted = -1;
            for (int guess = 0; guess < 256; guess++) {
                known[pos] = (byte) guess;
                for (int round = 0; round < rounds; round++) {
                    var reply = server.request(known);
                    totals[guess] += reply.elapsedUs();
                    if (reply.ok() && accepted < 0) accepted = guess;
                }
            }
            int best = 0;
            for (int g = 1; g < 256; g++) {
                if (totals[g] > totals[best]) best = g; // slowest; ties go to the smaller byte
            }
            if (accepted >= 0) best = accepted;
            long runnerUp = Long.MIN_VALUE;
            for (int g = 0; g < 256; g++) {
                if (g != best) runnerUp = Math.max(runnerUp, totals[g]);
            }
            known[pos] = (byte) best;
            steps.add(Lib.obj("pos", pos, "byte", best, "total_us", totals[best],
                "margin_us", totals[best] - runnerUp, "totals", Arrays.stream(totals).boxed().toList()));
        }
        return new Attack(known, steps);
    }
}
