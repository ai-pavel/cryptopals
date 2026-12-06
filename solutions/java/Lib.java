import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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
}
