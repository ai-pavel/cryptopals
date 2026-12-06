import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.
 *
 * The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
 * Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).
 */
public final class MdHash {
    private MdHash() {}

    /** Block numbers a, b that collide, their common output and how many candidates were tried. */
    public record Collision(int a, int b, int out, int tries) {}

    /** How many times the compression function ran. */
    public static int calls = 0;

    private static final Map<Integer, Cipher> CIPHERS = new HashMap<>(); // one keyed cipher per state

    private static Cipher cipher(int h) {
        try {
            var aes = Cipher.getInstance("AES/ECB/NoPadding");
            var key = ByteBuffer.allocate(16).putInt(h).array();
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return aes;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    public static int compress(int h, byte[] block, int bits) {
        calls++;
        try {
            var out = CIPHERS.computeIfAbsent(h, MdHash::cipher).doFinal(block);
            return ByteBuffer.wrap(out).getInt() >>> (32 - bits);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The i-th candidate message block: just the counter as 16 bytes. */
    public static byte[] block(int i) {
        return ByteBuffer.allocate(16).putLong(8, i).array();
    }

    /** Runs whole 16-byte blocks through the compression function, without the final padding. */
    public static int absorb(int h, byte[] data, int bits) {
        for (var block : Lib.blocks(data)) h = compress(h, block, bits);
        return h;
    }

    /** The padding block carries the message length — the Merkle–Damgård strengthening. */
    public static int finish(int h, int totalLen, int bits) {
        return compress(h, block(totalLen), bits);
    }

    public static int md(byte[] data, int h, int bits) {
        return finish(absorb(h, data, bits), data.length, bits);
    }

    /**
     * Finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).
     *
     * With h1 == h2 it finds two different blocks.
     */
    public static Collision collide(int h1, int h2, int bits) {
        Map<Integer, Integer> seen1 = new HashMap<>(), seen2 = new HashMap<>();
        for (int t = 0; ; t++) {
            int x = compress(h1, block(t), bits);
            if (h1 == h2) {
                var earlier = seen1.put(x, t);
                if (earlier != null) return new Collision(earlier, t, x, t + 1);
            } else {
                int y = compress(h2, block(t), bits);
                seen1.putIfAbsent(x, t);
                seen2.putIfAbsent(y, t);
                if (seen2.containsKey(x)) return new Collision(t, seen2.get(x), x, t + 1);
                if (seen1.containsKey(y)) return new Collision(seen1.get(y), t, y, t + 1);
            }
        }
    }
}
