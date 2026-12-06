import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/** Challenge 21 — Implement the MT19937 Mersenne Twister RNG. */
public final class C21 {
    static final int SEED = 5489;                  // the reference implementation's default seed
    static final long KNOWN_FIRST = 3499211612L;   // its well-known first output

    public static Lib.Result solve() {
        var gen = new Lib.Mt19937(SEED);
        var steps = new ArrayList<Map<String, Object>>();
        long first = 0;
        for (int i = 0; i < 10; i++) {
            int raw = gen.raw();
            var stages = Lib.Mt19937.temperStages(raw);
            if (i == 0) first = Lib.unsigned(stages[3]);
            steps.add(Lib.obj("index", i, "raw", Lib.unsigned(raw), "stages", Lib.unsigned(stages)));
        }
        // state right after seeding, before the first twist
        var stateHead = Arrays.copyOf(new Lib.Mt19937(SEED).state(), 6);
        return new Lib.Result(String.valueOf(first), Lib.obj(
            "seed", SEED,
            "state_head", Lib.unsigned(stateHead),
            "steps", steps,
            "known_first", KNOWN_FIRST,
            "matches", first == KNOWN_FIRST));
    }
}
