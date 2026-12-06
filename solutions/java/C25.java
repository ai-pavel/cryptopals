import java.util.Arrays;

/**
 * Challenge 25 — Break "random access read/write" AES CTR.
 *
 * An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
 * ciphertext makes it return the keystream itself.
 */
public final class C25 {
    private static final byte[] KEY = new Lib.Rng(25).bytes(16);
    private static final long NONCE = 0;

    /** The exposed API: replace plaintext bytes at offset and return the new ciphertext. */
    static byte[] edit(byte[] ct, int offset, byte[] newText) {
        var plain = Lib.ctr(KEY, NONCE, ct);
        System.arraycopy(newText, 0, plain, offset, newText.length);
        return Lib.ctr(KEY, NONCE, plain);
    }

    public static Lib.Result solve() {
        var secret = Lib.pkcs7Unpad(Lib.ecbDecrypt(Lib.bytes("YELLOW SUBMARINE"), Lib.readBase64("data/25.txt")));
        var ct = Lib.ctr(KEY, NONCE, secret);

        var keystream = edit(ct, 0, new byte[ct.length]); // zeros XOR keystream = keystream
        var recovered = Lib.xorRepeat(ct, keystream);

        var text = Lib.text(recovered);
        return new Lib.Result(text.split("\n", 2)[0], Lib.obj(
            "length", ct.length,
            "ciphertext_head", Lib.hex(Arrays.copyOf(ct, 32)),
            "keystream_head", Lib.hex(Arrays.copyOf(keystream, 32)),
            "plaintext_head", Lib.hex(Arrays.copyOf(recovered, 32)),
            "edits", 1,
            "plaintext", text,
            "correct", Arrays.equals(recovered, secret)));
    }
}
