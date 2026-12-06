import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 23 — Clone an MT19937 RNG from its output.
 *
 * Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
 * and from then on our copy produces the same numbers as the original.
 */
public final class C23 {
    static final int N = Lib.Mt19937.N;
    static final int PREDICT = 1000;

    public static Lib.Result solve() {
        var victim = new Lib.Mt19937(new Lib.Rng(23).u32());
        var outputs = new int[N];
        for (int i = 0; i < N; i++) outputs[i] = victim.next();

        var clone = Lib.Mt19937.fromState(Arrays.stream(outputs).map(Lib.Mt19937::untemper).toArray());
        int hits = 0;
        var sample = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < PREDICT; i++) {
            int real = victim.next(), ours = clone.next();
            if (real == ours) hits++;
            if (i < 8) sample.add(Lib.obj("real", Lib.unsigned(real), "predicted", Lib.unsigned(ours)));
        }

        var steps = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < 8; i++) {
            steps.add(Lib.obj("index", i, "out", Lib.unsigned(outputs[i]),
                "stages", Lib.unsigned(Lib.Mt19937.untemperStages(outputs[i]))));
        }
        return new Lib.Result(hits + "/" + PREDICT, Lib.obj(
            "observed", N,
            "steps", steps,
            "sample", sample,
            "hits", hits,
            "predict", PREDICT));
    }
}
