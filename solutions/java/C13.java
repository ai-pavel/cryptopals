import java.util.List;
import java.util.Map;

/**
 * Challenge 13 — ECB cut-and-paste.
 *
 * ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
 * We build a block that decrypts to "admin" + padding and paste it after "...&role=".
 */
public final class C13 {
    private static final byte[] KEY = new Lib.Rng(13).bytes(16);

    static Map<String, Object> parseKv(String text) {
        var map = Lib.obj();
        for (var pair : text.split("&")) {
            var kv = pair.split("=", 2);
            map.put(kv[0], kv[1]);
        }
        return map;
    }

    static String profileFor(String email) {
        email = email.replace("&", "").replace("=", ""); // eat the metacharacters
        return "email=" + email + "&uid=10&role=user";
    }

    static byte[] oracle(String email) {
        return Lib.ecbEncrypt(KEY, Lib.pkcs7Pad(Lib.bytes(profileFor(email))));
    }

    /** One oracle call. `plain` is what happens inside the oracle; the attacker only sees `cipher`. */
    static Map<String, Object> step(String title, String email, List<Integer> take, List<String> cipher) {
        var padded = Lib.pkcs7Pad(Lib.bytes(profileFor(email)));
        return Lib.obj("title", title, "email_hex", Lib.hex(Lib.bytes(email)),
            "plain", Lib.hexBlocks(padded), "cipher", cipher, "take", take);
    }

    public static Lib.Result solve() {
        // "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
        var emailA = "foo12@bar.com";
        // 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
        var emailB = "A".repeat(10) + Lib.text(Lib.pkcs7Pad(Lib.bytes("admin")));

        var a = Lib.hexBlocks(oracle(emailA));
        var b = Lib.hexBlocks(oracle(emailB));
        var forged = Lib.unhex(a.get(0) + a.get(1) + b.get(1));

        var decrypted = Lib.text(Lib.pkcs7Unpad(Lib.ecbDecrypt(KEY, forged)));
        var profile = parseKv(decrypted);
        return new Lib.Result((String) profile.get("role"), Lib.obj(
            "steps", List.of(step("prefix", emailA, List.of(0, 1), a), step("admin", emailB, List.of(1), b)),
            "forged", Lib.hexBlocks(forged),
            "decrypted", decrypted,
            "profile", profile));
    }
}
