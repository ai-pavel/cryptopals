import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Challenge 15 — PKCS#7 padding validation. */
public final class C15 {
    static final List<String> CASES = List.of(
        "ICE ICE BABY\4\4\4\4",
        "ICE ICE BABY\5\5\5\5",
        "ICE ICE BABY\1\2\3\4",
        "YELLOW SUBMARINE" + "\20".repeat(16), // a whole block of padding is valid
        "ICE ICE BABY!!!\1",
        "ICE ICE BABY\0\0\0\0",                // zero is never a valid padding byte
        "ICE ICE BABY\4\4\4");                 // not a multiple of the block size

    public static Lib.Result solve() {
        var steps = new ArrayList<Map<String, Object>>();
        for (var text : CASES) {
            var input = Lib.bytes(text);
            try {
                var stripped = Lib.text(Lib.pkcs7Unpad(input));
                steps.add(Lib.obj("input", Lib.hex(input), "valid", true, "reason", "ok", "stripped", stripped));
            } catch (IllegalArgumentException e) {
                steps.add(Lib.obj("input", Lib.hex(input), "valid", false, "reason", e.getMessage(), "stripped", ""));
            }
        }
        return new Lib.Result((String) steps.get(0).get("stripped"), Lib.obj("steps", steps));
    }
}
