import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 30 — Break an MD4 keyed MAC using length extension.
 *
 * The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
 */
public final class C30 {
    static final String MESSAGE = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
    static final String EXTRA = ";admin=true";
    private static final byte[] KEY;

    static {
        var rng = new Lib.Rng(30);
        KEY = rng.bytes(rng.randint(4, 24));
    }

    static boolean verify(byte[] message, byte[] tag) {
        return Arrays.equals(Hashes.md4(Lib.concat(KEY, message)), tag);
    }

    public static Lib.Result solve() {
        byte[] message = Lib.bytes(MESSAGE), extra = Lib.bytes(EXTRA);
        var tag = Hashes.md4(Lib.concat(KEY, message));
        var registers = Hashes.words(tag, false); // four little-endian registers a..d

        var steps = new ArrayList<Map<String, Object>>();
        byte[] forgedMessage = {}, forgedTag = {};
        int keyLen = 0;
        for (; keyLen <= 32; keyLen++) {
            // The padding the server's hash already absorbed.
            var glue = Hashes.mdPadding(keyLen + message.length, false);
            var candidate = Lib.concat(message, glue, extra);
            var newTag = Hashes.md4(extra, registers, keyLen + message.length + glue.length);
            boolean ok = verify(candidate, newTag);
            steps.add(Lib.obj("key_len", keyLen, "glue_len", glue.length, "tag", Lib.hex(newTag), "valid", ok));
            if (ok) {
                forgedMessage = candidate;
                forgedTag = newTag;
                break;
            }
        }
        keyLen = Math.min(keyLen, 32); // the last length tried

        return new Lib.Result(Lib.hex(forgedTag), Lib.obj(
            "test_vector", Lib.obj("input", "abc", "md4", Lib.hex(Hashes.md4(Lib.bytes("abc"))),
                "expected", "a448017aaf21d8525fc10ae87aa6729d"),
            "message", MESSAGE,
            "extra", EXTRA,
            "original_tag", Lib.hex(tag),
            "registers", Lib.unsigned(registers),
            "steps", steps,
            "key_len", keyLen,
            "key_len_correct", keyLen == KEY.length,
            "forged_message", Lib.hex(forgedMessage),
            "forged_tag", Lib.hex(forgedTag),
            "accepted", verify(forgedMessage, forgedTag)));
    }
}
