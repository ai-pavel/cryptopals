/**
 * Challenge 47 — Bleichenbacher's PKCS 1.5 Padding Oracle (Simple Case).
 *
 * The server reveals whether a decrypted block starts with 00 02. Multiplying the ciphertext by
 * chosen numbers and watching that one bit narrows the plaintext down to a single value.
 */
public final class C47 {
    public static Lib.Result solve() {
        return Bb98.run(4743, 128, "kick it, CC");
    }
}
