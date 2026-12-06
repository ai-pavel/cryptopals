import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;

/**
 * Challenge 26 — CTR bitflipping.
 *
 * In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
 * plaintext bit — and, unlike CBC, nothing else is damaged.
 */
public final class C26 {
    static final String PREFIX = "comment1=cooking%20MCs;userdata=";
    static final String SUFFIX = ";comment2=%20like%20a%20pound%20of%20bacon";
    private static final byte[] KEY = new Lib.Rng(26).bytes(16);
    private static final long NONCE = 0;

    static byte[] encrypt(String userdata) {
        var quoted = userdata.replace(";", "%3B").replace("=", "%3D");
        return Lib.ctr(KEY, NONCE, Lib.bytes(PREFIX + quoted + SUFFIX));
    }

    static byte[] decrypt(byte[] ct) {
        return Lib.ctr(KEY, NONCE, ct);
    }

    static boolean isAdmin(byte[] ct) {
        return new String(decrypt(ct), StandardCharsets.ISO_8859_1).contains(";admin=true;");
    }

    public static Lib.Result solve() {
        var userdata = ":admin<true:"; // one bit away from ";admin=true;" and not quoted
        var original = encrypt(userdata);
        var ct = original.clone();
        var before = decrypt(original);

        var steps = new ArrayList<Map<String, Object>>();
        for (int offset : new int[] {0, 6, 11}) {
            int pos = PREFIX.length() + offset; // our data sits right after the known prefix
            int old = ct[pos] & 0xff;
            ct[pos] ^= 1;
            var now = decrypt(ct);
            steps.add(Lib.obj("pos", pos, "offset", offset, "ct_before", old, "ct_after", ct[pos] & 0xff,
                "pt_before", before[pos] & 0xff, "pt_after", now[pos] & 0xff, "plain", Lib.hex(now)));
        }

        boolean admin = isAdmin(ct);
        return new Lib.Result(String.valueOf(admin), Lib.obj(
            "userdata", userdata,
            "start", PREFIX.length(),
            "cipher", Lib.hex(original),
            "plain", Lib.hex(before),
            "admin_before", isAdmin(original),
            "steps", steps,
            "cipher_after", Lib.hex(ct),
            "admin_after", admin));
    }
}
