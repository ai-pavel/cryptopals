import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/** Challenge 9 — Implement PKCS#7 padding. */
public final class C09 {
    static final String MESSAGE = "YELLOW SUBMARINE";

    public static Lib.Result solve() {
        var message = Lib.bytes(MESSAGE);
        var padded = Lib.hex(Lib.pkcs7Pad(message, 20));
        // For the player: the same message cut to every length, padded to 16-byte blocks.
        var steps = new ArrayList<Map<String, Object>>();
        for (int n = 0; n <= message.length; n++) {
            var out = Lib.pkcs7Pad(Arrays.copyOf(message, n));
            steps.add(Lib.obj("len", n, "pad", out.length - n, "padded", Lib.hex(out)));
        }
        return new Lib.Result(padded, Lib.obj(
            "message", MESSAGE, "block_size", 20, "padded", padded, "steps", steps));
    }
}
