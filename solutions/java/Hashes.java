import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/**
 * SHA-1, MD4 and HMAC written from the specifications.
 *
 * Both hash functions can be resumed from a given internal state, which is what a
 * length-extension attack needs. Registers are ints: the arithmetic wraps to 32 bits by itself.
 */
public final class Hashes {
    private Hashes() {}

    private static final int[] SHA1_INIT = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    public static final int[] MD4_INIT = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476};

    /** Merkle–Damgård padding for a message of totalLen bytes: 0x80, zeros, 64-bit bit length. */
    public static byte[] mdPadding(long totalLen, boolean bigEndian) {
        int zeros = (int) Math.floorMod(55 - totalLen, 64L);
        var out = ByteBuffer.allocate(1 + zeros + 8).order(order(bigEndian));
        out.put((byte) 0x80).position(1 + zeros).putLong(totalLen * 8);
        return out.array();
    }

    /** Bytes → 32-bit words. This is also how a digest turns back into the hash registers. */
    public static int[] words(byte[] data, boolean bigEndian) {
        var out = new int[data.length / 4];
        ByteBuffer.wrap(data).order(order(bigEndian)).asIntBuffer().get(out);
        return out;
    }

    /** 32-bit words → bytes: the inverse of words(). */
    public static byte[] bytes(int[] words, boolean bigEndian) {
        var out = ByteBuffer.allocate(words.length * 4).order(order(bigEndian));
        for (int w : words) out.putInt(w);
        return out.array();
    }

    private static ByteOrder order(boolean bigEndian) {
        return bigEndian ? ByteOrder.BIG_ENDIAN : ByteOrder.LITTLE_ENDIAN;
    }

    private static int[] sha1Compress(int[] state, byte[] block) {
        var w = Arrays.copyOf(words(block, true), 80);
        for (int i = 16; i < 80; i++) w[i] = Integer.rotateLeft(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        int a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
        for (int i = 0; i < 80; i++) {
            int f, k;
            if (i < 20) {
                f = (b & c) | (~b & d);
                k = 0x5A827999;
            } else if (i < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            } else if (i < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }
            int t = Integer.rotateLeft(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = Integer.rotateLeft(b, 30);
            b = a;
            a = t;
        }
        return new int[] {state[0] + a, state[1] + b, state[2] + c, state[3] + d, state[4] + e};
    }

    public static byte[] sha1(byte[] data) {
        return sha1(data, SHA1_INIT, 0);
    }

    /** SHA-1 of data, continuing a hash that already absorbed priorLen bytes and reached this state. */
    public static byte[] sha1(byte[] data, int[] state, long priorLen) {
        var padded = Lib.concat(data, mdPadding(priorLen + data.length, true));
        for (int i = 0; i < padded.length; i += 64) state = sha1Compress(state, Arrays.copyOfRange(padded, i, i + 64));
        return bytes(state, true);
    }

    private interface Mix {
        int apply(int b, int c, int d);
    }

    // The three MD4 rounds: mixing function, message word order, shifts and additive constant.
    private static final Mix[] MD4_MIX = {
        (b, c, d) -> (b & c) | (~b & d),
        (b, c, d) -> (b & c) | (b & d) | (c & d),
        (b, c, d) -> b ^ c ^ d,
    };
    private static final int[][] MD4_ORDER = {
        {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
        {0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15},
        {0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15},
    };
    private static final int[][] MD4_SHIFTS = {{3, 7, 11, 19}, {3, 5, 9, 13}, {3, 9, 11, 15}};
    private static final int[] MD4_ADD = {0, 0x5A827999, 0x6ED9EBA1};

    /** The MD4 compression function: one 64-byte block applied to the four registers. */
    public static int[] md4Compress(int[] state, byte[] block) {
        var x = words(block, false);
        int a = state[0], b = state[1], c = state[2], d = state[3];
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < 16; i++) {
                int t = a + MD4_MIX[round].apply(b, c, d) + x[MD4_ORDER[round][i]] + MD4_ADD[round];
                // Each step updates one register; rotating the roles gives the order a, d, c, b.
                a = d;
                d = c;
                c = b;
                b = Integer.rotateLeft(t, MD4_SHIFTS[round][i % 4]);
            }
        }
        return new int[] {state[0] + a, state[1] + b, state[2] + c, state[3] + d};
    }

    public static byte[] md4(byte[] data) {
        return md4(data, MD4_INIT, 0);
    }

    /** MD4 of data, continuing a hash that already absorbed priorLen bytes and reached this state. */
    public static byte[] md4(byte[] data, int[] state, long priorLen) {
        var padded = Lib.concat(data, mdPadding(priorLen + data.length, false));
        for (int i = 0; i < padded.length; i += 64) state = md4Compress(state, Arrays.copyOfRange(padded, i, i + 64));
        return bytes(state, false);
    }

    public static byte[] hmacSha1(byte[] key, byte[] message) {
        if (key.length > 64) key = sha1(key);
        key = Arrays.copyOf(key, 64); // zero-padded to the block size
        var inner = sha1(Lib.concat(Lib.xorSingle(key, 0x36), message));
        return sha1(Lib.concat(Lib.xorSingle(key, 0x5C), inner));
    }
}
