import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;

/**
 * Challenge 16 — CBC bitflipping attacks.
 *
 * In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
 * Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
 * (and scrambles plaintext block i-1, which we do not care about).
 */
public final class C16 {
    static final String PREFIX = "comment1=cooking%20MCs;userdata=";
    static final String SUFFIX = ";comment2=%20like%20a%20pound%20of%20bacon";
    private static final byte[] KEY, IV;

    static {
        var rng = new Lib.Rng(16);
        KEY = rng.bytes(16);
        IV = rng.bytes(16);
    }

    static byte[] encrypt(String userdata) {
        var quoted = userdata.replace(";", "%3B").replace("=", "%3D");
        return Lib.cbcEncrypt(KEY, IV, Lib.pkcs7Pad(Lib.bytes(PREFIX + quoted + SUFFIX)));
    }

    static byte[] decrypt(byte[] ct) {
        return Lib.pkcs7Unpad(Lib.cbcDecrypt(KEY, IV, ct));
    }

    static boolean isAdmin(byte[] ct) {
        // Latin-1 maps every byte to one char, so the scrambled block cannot break the search.
        return new String(decrypt(ct), StandardCharsets.ISO_8859_1).contains(";admin=true;");
    }

    public static Lib.Result solve() {
        // ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
        var userdata = ":admin<true:";
        var original = encrypt(userdata);
        var ct = original.clone();
        var before = decrypt(original);

        // The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
        int targetBlock = PREFIX.length() / 16;
        var steps = new ArrayList<Map<String, Object>>();
        for (int offset : new int[] {0, 6, 11}) {
            int pos = (targetBlock - 1) * 16 + offset;
            int old = ct[pos] & 0xff;
            ct[pos] ^= 1;
            var now = decrypt(ct);
            steps.add(Lib.obj(
                "block", targetBlock - 1,
                "offset", offset,
                "ct_before", old,
                "ct_after", ct[pos] & 0xff,
                "pt_before", before[targetBlock * 16 + offset] & 0xff,
                "pt_after", now[targetBlock * 16 + offset] & 0xff,
                "cipher", Lib.hexBlocks(ct),
                "plain", Lib.hexBlocks(now)));
        }

        boolean admin = isAdmin(ct);
        return new Lib.Result(String.valueOf(admin), Lib.obj(
            "userdata", userdata,
            "target_block", targetBlock,
            "cipher", Lib.hexBlocks(original),
            "plain", Lib.hexBlocks(before),
            "admin_before", isAdmin(original),
            "steps", steps,
            "admin_after", admin));
    }
}
