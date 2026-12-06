import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Challenge 7 — AES in ECB mode: every block is decrypted independently. */
public final class C07 {
    static final String KEY = "YELLOW SUBMARINE";

    /** Only the AES block transform comes from javax.crypto; the ECB loop is ours. */
    static byte[] ecbDecrypt(byte[] key, byte[] data) throws GeneralSecurityException {
        var aes = Cipher.getInstance("AES/ECB/NoPadding");
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        var out = new byte[data.length];
        for (int i = 0; i < data.length; i += 16) aes.doFinal(data, i, 16, out, i);
        return out;
    }

    public static Lib.Result solve() {
        var ct = Lib.readBase64("data/7.txt");
        byte[] padded;
        try {
            padded = ecbDecrypt(Lib.bytes(KEY), ct);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
        int pad = padded[padded.length - 1] & 0xff; // strip PKCS#7
        var plaintext = Lib.text(Arrays.copyOf(padded, padded.length - pad));

        var blocks = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < ct.length; i += 16) {
            blocks.add(Lib.obj(
                "ciphertext", Lib.hex(Arrays.copyOfRange(ct, i, i + 16)),
                "plaintext", Lib.hex(Arrays.copyOfRange(padded, i, i + 16))));
        }
        return new Lib.Result(plaintext.split("\n", 2)[0],
            Lib.obj("key", KEY, "blocks", blocks, "plaintext", plaintext));
    }
}
