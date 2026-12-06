import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 29 — Break a SHA-1 keyed MAC using length extension.
 *
 * A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
 * a valid MAC for key || message || padding || extra without ever knowing the key.
 */
public final class C29 {
    static final String MESSAGE = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
    static final String EXTRA = ";admin=true";
    private static final byte[] KEY; // the attacker knows neither the key nor its length

    static {
        var rng = new Lib.Rng(29);
        KEY = rng.bytes(rng.randint(4, 24));
    }

    static boolean verify(byte[] message, byte[] tag) {
        return Arrays.equals(Hashes.sha1(Lib.concat(KEY, message)), tag);
    }

    public static Lib.Result solve() {
        byte[] message = Lib.bytes(MESSAGE), extra = Lib.bytes(EXTRA);
        var tag = Hashes.sha1(Lib.concat(KEY, message));
        var registers = Hashes.words(tag, true); // the digest is the internal state a..e

        var steps = new ArrayList<Map<String, Object>>();
        byte[] forgedMessage = {}, forgedTag = {};
        int keyLen = 0;
        for (; keyLen <= 32; keyLen++) {
            // The padding the server's hash already absorbed.
            var glue = Hashes.mdPadding(keyLen + message.length, true);
            var candidate = Lib.concat(message, glue, extra);
            var newTag = Hashes.sha1(extra, registers, keyLen + message.length + glue.length);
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
