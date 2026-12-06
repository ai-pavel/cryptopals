import java.util.Arrays;
import java.util.List;

/** Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message). */
public final class C28 {
    private static final byte[] KEY = new Lib.Rng(28).bytes(16);
    static final String MESSAGE = "transfer 100 coins to alice";

    static byte[] mac(byte[] message) {
        return Hashes.sha1(Lib.concat(KEY, message));
    }

    static boolean verify(byte[] message, byte[] tag) {
        return Arrays.equals(mac(message), tag);
    }

    public static Lib.Result solve() {
        var message = Lib.bytes(MESSAGE);
        var tag = mac(message);
        var tamperedText = MESSAGE.replace("100", "900");
        var tampered = Lib.bytes(tamperedText);
        var unkeyed = Hashes.sha1(tampered); // without the key the best an outsider can do is hash the message alone
        var checks = List.of(
            Lib.obj("case", "original", "message", MESSAGE, "tag", Lib.hex(tag), "valid", verify(message, tag)),
            Lib.obj("case", "tampered_message", "message", tamperedText, "tag", Lib.hex(tag),
                "valid", verify(tampered, tag)),
            Lib.obj("case", "tag_without_key", "message", tamperedText, "tag", Lib.hex(unkeyed),
                "valid", verify(tampered, unkeyed)));
        return new Lib.Result(Lib.hex(tag), Lib.obj(
            "test_vector", Lib.obj("input", "abc", "sha1", Lib.hex(Hashes.sha1(Lib.bytes("abc"))),
                "expected", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            "key_len", KEY.length,
            "checks", checks));
    }
}
