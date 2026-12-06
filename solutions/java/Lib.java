import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** Shared primitives for the cryptopals solutions (Java). */
public final class Lib {
    private Lib() {}

    /** A challenge result: the answer and the data for the visualization. */
    public record Result(String answer, Map<String, Object> data) {}

    /** The best single-byte key and its score. */
    public record Best(int key, int score) {}

    // English letter frequencies in per mille (a..z); the space is the most frequent character.
    private static final int[] FREQ = {
        82, 15, 28, 43, 127, 22, 20, 61, 70, 2, 8, 40, 24, 67, 75, 19, 1, 60, 63, 91, 28, 10,
        24, 2, 20, 1,
    };
    private static final int SPACE = 130;
    private static final int PENALTY = -200; // non-printable byte

    private static final int[] BYTE_SCORE = new int[256];

    static {
        for (int b = 0; b < 256; b++) BYTE_SCORE[b] = byteScore(b);
    }

    private static int byteScore(int b) {
        if (b != 10 && (b < 32 || b > 126)) return PENALTY;
        int c = Character.toLowerCase(b);
        return c == ' ' ? SPACE : c >= 'a' && c <= 'z' ? FREQ[c - 'a'] : 0;
    }

    /** Integer measure of how English-like the data is, identical in every language. */
    public static int score(byte[] data) {
        int sum = 0;
        for (byte b : data) sum += BYTE_SCORE[b & 0xff];
        return sum;
    }

    public static byte[] xorSingle(byte[] data, int key) {
        var out = new byte[data.length];
        for (int i = 0; i < data.length; i++) out[i] = (byte) (data[i] ^ key);
        return out;
    }

    public static byte[] xorRepeat(byte[] data, byte[] key) {
        var out = new byte[data.length];
        for (int i = 0; i < data.length; i++) out[i] = (byte) (data[i] ^ key[i % key.length]);
        return out;
    }

    /** Best single-byte key. On a tie the smaller key wins. */
    public static Best bestSingle(byte[] data) {
        var best = new Best(0, score(data));
        for (int key = 1; key < 256; key++) {
            int s = score(xorSingle(data, key));
            if (s > best.score()) best = new Best(key, s);
        }
        return best;
    }

    public static int hamming(byte[] a, byte[] b) {
        int bits = 0;
        for (int i = 0; i < Math.min(a.length, b.length); i++) {
            bits += Integer.bitCount((a[i] ^ b[i]) & 0xff);
        }
        return bits;
    }

    /** Non-empty lines of a file, trimmed. */
    public static List<String> readLines(String path) {
        try (var lines = Files.lines(Path.of(path))) {
            return lines.map(String::strip).filter(s -> !s.isEmpty()).toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** A base64 file (with newlines) → bytes. */
    public static byte[] readBase64(String path) {
        try {
            return Base64.getMimeDecoder().decode(Files.readString(Path.of(path)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static String hex(byte[] data) {
        return HexFormat.of().formatHex(data);
    }

    public static byte[] unhex(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    public static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    public static String text(byte[] data) {
        return new String(data, StandardCharsets.UTF_8);
    }

    /** A JSON object that keeps field order: obj("key", value, "key2", value2, ...). */
    public static Map<String, Object> obj(Object... pairs) {
        var map = new LinkedHashMap<String, Object>();
        for (int i = 0; i < pairs.length; i += 2) map.put((String) pairs[i], pairs[i + 1]);
        return map;
    }

    public static byte[] concat(byte[]... parts) {
        int n = 0;
        for (var p : parts) n += p.length;
        var out = new byte[n];
        int at = 0;
        for (var p : parts) {
            System.arraycopy(p, 0, out, at, p.length);
            at += p.length;
        }
        return out;
    }

    /** Appends N bytes of value N so the length becomes a multiple of size (a full block if aligned). */
    public static byte[] pkcs7Pad(byte[] data, int size) {
        int n = size - data.length % size;
        var out = Arrays.copyOf(data, data.length + n);
        Arrays.fill(out, data.length, out.length, (byte) n);
        return out;
    }

    public static byte[] pkcs7Pad(byte[] data) {
        return pkcs7Pad(data, 16);
    }

    /** Strips PKCS#7 padding; throws IllegalArgumentException if the padding is malformed. */
    public static byte[] pkcs7Unpad(byte[] data) {
        if (data.length == 0 || data.length % 16 != 0) throw new IllegalArgumentException("bad_length");
        int n = data[data.length - 1] & 0xff;
        if (n == 0 || n > 16) throw new IllegalArgumentException("bad_value");
        for (int i = data.length - n; i < data.length; i++) {
            if ((data[i] & 0xff) != n) throw new IllegalArgumentException("mismatch");
        }
        return Arrays.copyOf(data, data.length - n);
    }

    /** The data split into 16-byte blocks (the last one may be shorter). */
    public static List<byte[]> blocks(byte[] data) {
        var out = new ArrayList<byte[]>();
        for (int i = 0; i < data.length; i += 16) {
            out.add(Arrays.copyOfRange(data, i, Math.min(i + 16, data.length)));
        }
        return out;
    }

    /** The 16-byte blocks as hex strings: handy for JSON and for comparing blocks. */
    public static List<String> hexBlocks(byte[] data) {
        return blocks(data).stream().map(Lib::hex).toList();
    }

    /** Number of 16-byte blocks that duplicate an earlier block. */
    public static int countRepeats(byte[] data) {
        var blocks = hexBlocks(data);
        return blocks.size() - new HashSet<>(blocks).size();
    }

    /** Only the AES block transform comes from javax.crypto; the modes are written by hand. */
    private static byte[] aes(int mode, byte[] key, byte[] data) {
        try {
            var aes = Cipher.getInstance("AES/ECB/NoPadding");
            aes.init(mode, new SecretKeySpec(key, "AES"));
            var out = new byte[data.length];
            for (int i = 0; i < data.length; i += 16) aes.doFinal(data, i, 16, out, i);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static byte[] ecbEncrypt(byte[] key, byte[] data) {
        return aes(Cipher.ENCRYPT_MODE, key, data);
    }

    public static byte[] ecbDecrypt(byte[] key, byte[] data) {
        return aes(Cipher.DECRYPT_MODE, key, data);
    }

    /** CBC: each plaintext block is XORed with the previous ciphertext block before encryption. */
    public static byte[] cbcEncrypt(byte[] key, byte[] iv, byte[] data) {
        var out = new byte[data.length];
        var prev = iv;
        for (int i = 0; i < data.length; i += 16) {
            prev = ecbEncrypt(key, xorRepeat(Arrays.copyOfRange(data, i, i + 16), prev));
            System.arraycopy(prev, 0, out, i, 16);
        }
        return out;
    }

    public static byte[] cbcDecrypt(byte[] key, byte[] iv, byte[] data) {
        var out = ecbDecrypt(key, data);
        for (int i = 0; i < out.length; i++) out[i] ^= i < 16 ? iv[i] : data[i - 16];
        return out;
    }

    /**
     * xorshift32: deterministic "randomness", so every language produces the same trace.
     *
     * The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
     */
    public static final class Rng {
        private int x; // an unsigned 32-bit value: hence >>> and remainderUnsigned

        public Rng(int seed) {
            x = seed ^ 0x9E3779B9;
            if (x == 0) x = 1;
        }

        public int u32() {
            x ^= x << 13;
            x ^= x >>> 17;
            x ^= x << 5;
            return x;
        }

        /** Uniform-ish integer in [lo, hi]. */
        public int randint(int lo, int hi) {
            return lo + Integer.remainderUnsigned(u32(), hi - lo + 1);
        }

        public byte[] bytes(int n) {
            var out = new byte[n];
            for (int i = 0; i < n; i++) out[i] = (byte) (u32() >>> 16);
            return out;
        }
    }
}
