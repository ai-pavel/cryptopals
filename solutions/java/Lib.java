import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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

    /** A file with one base64 string per line → one byte array per line. */
    public static List<byte[]> readBase64Lines(String path) {
        return readLines(path).stream().map(Base64.getDecoder()::decode).toList();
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

    /** The CTR counter block: 64-bit little-endian nonce || 64-bit little-endian block number. */
    public static byte[] counterBlock(long nonce, long block) {
        return ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putLong(nonce).putLong(block).array();
    }

    /** CTR: encrypt a running counter and XOR the result with the data. The same call decrypts. */
    public static byte[] ctr(byte[] key, long nonce, byte[] data) {
        var out = new byte[data.length];
        for (int i = 0; i < data.length; i += 16) {
            var stream = ecbEncrypt(key, counterBlock(nonce, i / 16));
            for (int j = i; j < Math.min(i + 16, data.length); j++) out[j] = (byte) (data[j] ^ stream[j - i]);
        }
        return out;
    }

    // How often each letter (a..z) starts an English word, in per mille. Used for the first column of a text.
    private static final int[] FIRST_FREQ = {
        117, 44, 52, 32, 28, 40, 16, 42, 73, 5, 9, 24, 38, 23, 76, 43, 2, 28, 67, 160, 12, 8,
        55, 1, 8, 1,
    };

    /**
     * Score for bytes that each start a line: capital letters, weighted by word-initial frequency.
     *
     * XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
     * equally good keys under score(). Expecting capitals at the start of a line breaks the tie.
     */
    public static int scoreFirst(byte[] data) {
        int total = 0;
        for (byte signed : data) {
            int b = signed & 0xff;
            if (b >= 'A' && b <= 'Z') total += FIRST_FREQ[b - 'A'];
            else if (b >= 'a' && b <= 'z') total += FIRST_FREQ[b - 'a'] / 2;
            else total += BYTE_SCORE[b];
        }
        return total;
    }

    /** Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key. */
    public static int bestColumnKey(byte[] column, boolean first) {
        int bestKey = 0, bestScore = Integer.MIN_VALUE;
        for (int key = 0; key < 256; key++) {
            var plain = xorSingle(column, key);
            int s = first ? scoreFirst(plain) : score(plain);
            if (s > bestScore) {
                bestKey = key;
                bestScore = s;
            }
        }
        return bestKey;
    }

    /** A 32-bit word as the non-negative number it stands for (Java ints are signed). */
    public static long unsigned(int word) {
        return word & 0xFFFFFFFFL;
    }

    /** 32-bit words as non-negative numbers, ready for JSON. */
    public static List<Long> unsigned(int[] words) {
        return Arrays.stream(words).mapToObj(Lib::unsigned).toList();
    }

    /**
     * MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.
     *
     * Words are kept in ints: the arithmetic wraps to 32 bits by itself, and >>> is the logical shift.
     */
    public static final class Mt19937 {
        public static final int N = 624;
        private static final int M = 397;

        private final int[] mt;
        private int index = N;

        public Mt19937(int seed) {
            mt = new int[N];
            mt[0] = seed;
            for (int i = 1; i < N; i++) mt[i] = 1812433253 * (mt[i - 1] ^ (mt[i - 1] >>> 30)) + i;
        }

        private Mt19937(int[] state) {
            mt = state.clone();
        }

        /** A generator that continues from a full 624-word state (used to clone one). */
        public static Mt19937 fromState(int[] state) {
            return new Mt19937(state);
        }

        /** A copy of the current state words. */
        public int[] state() {
            return mt.clone();
        }

        private void twist() {
            for (int i = 0; i < N; i++) {
                int y = (mt[i] & 0x80000000) | (mt[(i + 1) % N] & 0x7FFFFFFF);
                mt[i] = mt[(i + M) % N] ^ (y >>> 1) ^ ((y & 1) != 0 ? 0x9908B0DF : 0);
            }
            index = 0;
        }

        /** Next state word before tempering. */
        public int raw() {
            if (index >= N) twist();
            return mt[index++];
        }

        public int next() {
            return temper(raw());
        }

        /** The four tempering steps, returned one by one so they can be shown. */
        public static int[] temperStages(int y) {
            int y1 = y ^ (y >>> 11);
            int y2 = y1 ^ ((y1 << 7) & 0x9D2C5680);
            int y3 = y2 ^ ((y2 << 15) & 0xEFC60000);
            int y4 = y3 ^ (y3 >>> 18);
            return new int[] {y1, y2, y3, y4};
        }

        public static int temper(int y) {
            return temperStages(y)[3];
        }

        /** Inverts the tempering steps in reverse order; returns each intermediate value. */
        public static int[] untemperStages(int y) {
            int y3 = y ^ (y >>> 18);                    // a shift by >= 16 undoes itself in one step
            int y2 = y3 ^ ((y3 << 15) & 0xEFC60000);    // same for a left shift by 15 with this mask
            int y1 = y2;
            for (int i = 0; i < 4; i++) y1 = y2 ^ ((y1 << 7) & 0x9D2C5680); // 7 bits recovered per round
            int y0 = y1;
            for (int i = 0; i < 2; i++) y0 = y1 ^ (y0 >>> 11);              // 11 bits recovered per round
            return new int[] {y3, y2, y1, y0};
        }

        public static int untemper(int y) {
            return untemperStages(y)[3];
        }

        /** n keystream bytes: each 32-bit output contributes 4 bytes, least significant first. */
        public static byte[] keystream(int seed, int n) {
            var gen = new Mt19937(seed);
            var out = ByteBuffer.allocate((n + 3) / 4 * 4).order(ByteOrder.LITTLE_ENDIAN);
            while (out.hasRemaining()) out.putInt(gen.next());
            return Arrays.copyOf(out.array(), n);
        }

        public static byte[] crypt(int seed, byte[] data) {
            return xorRepeat(data, keystream(seed, data.length));
        }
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
