import java.util.ArrayList;
import java.util.Map;
import java.util.Objects;

/**
 * Challenge 22 — Crack an MT19937 seed.
 *
 * A generator seeded with the current time has only as many possible seeds as there were seconds
 * recently. We replay the clock backwards until the first output matches.
 * The waiting is simulated with a virtual clock, so the run is instant and reproducible.
 */
public final class C22 {
    static final int START = 1_700_000_000; // virtual "now" at the beginning, Unix seconds

    record Observed(int output, int now, int seed) {}

    /** Waits, seeds with the timestamp, waits again. Returns (first output, time now, secret seed). */
    static Observed routine(Lib.Rng rng) {
        int seed = START + rng.randint(40, 1000);
        int now = seed + rng.randint(40, 1000);
        return new Observed(new Lib.Mt19937(seed).next(), now, seed);
    }

    public static Lib.Result solve() {
        var seen = routine(new Lib.Rng(22));

        int tried = 0;
        Integer found = null;
        var recent = new ArrayList<Map<String, Object>>();
        for (int t = seen.now(); t > seen.now() - 3600; t--) {
            int value = new Lib.Mt19937(t).next();
            tried++;
            recent.add(Lib.obj("t", t, "out", Lib.unsigned(value), "match", value == seen.output()));
            if (value == seen.output()) {
                found = t;
                break;
            }
        }

        return new Lib.Result(String.valueOf(found), Lib.obj(
            "output", Lib.unsigned(seen.output()),
            "now", seen.now(),
            "tried", tried,
            // the last candidates before the hit
            "steps", recent.subList(Math.max(0, recent.size() - 12), recent.size()),
            "seed", found,
            "correct", Objects.equals(found, seen.seed())));
    }
}
