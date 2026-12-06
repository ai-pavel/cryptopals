/** Challenge 5 — Implement repeating-key XOR. */
public final class C05 {
    static final String PLAINTEXT =
        "Burning 'em, if you ain't quick and nimble\n"
            + "I go crazy when I hear a cymbal";
    static final String KEY = "ICE";

    public static Lib.Result solve() {
        var ct = Lib.hex(Lib.xorRepeat(Lib.bytes(PLAINTEXT), Lib.bytes(KEY)));
        return new Lib.Result(ct, Lib.obj("plaintext", PLAINTEXT, "key", KEY, "ciphertext", ct));
    }
}
