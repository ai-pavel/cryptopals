import java.util.Arrays;
import java.util.List;

/**
 * Challenge 24 — Create the MT19937 stream cipher and break it.
 *
 * The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
 * enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
 */
public final class C24 {
    static final String KNOWN = "A".repeat(14);
    static final int START = 1_700_000_000; // virtual clock, as in challenge 22
    static final int WINDOW = 3600;

    /** Is this password-reset token just MT19937 seeded with a recent timestamp? Returns the seed or -1. */
    static int timeSeedOf(byte[] token, int now) {
        for (int t = now; t > now - WINDOW; t--) {
            if (Arrays.equals(Lib.Mt19937.keystream(t, token.length), token)) return t;
        }
        return -1;
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(24);
        int seed = rng.randint(0, 0xFFFF);
        var prefix = rng.bytes(rng.randint(4, 20));
        var known = Lib.bytes(KNOWN);
        var ct = Lib.Mt19937.crypt(seed, Lib.concat(prefix, known));

        // Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
        int from = ct.length - known.length;
        var tail = Arrays.copyOfRange(ct, from, ct.length);
        var want = Lib.xorRepeat(tail, known); // the keystream those bytes must have had
        int found = -1;
        for (int guess = 0; guess < 0x10000; guess++) {
            var stream = Lib.Mt19937.keystream(guess, ct.length);
            if (Arrays.equals(stream, from, ct.length, want, 0, want.length)) {
                found = guess;
                break;
            }
        }
        var plaintext = Lib.Mt19937.crypt(found, ct);

        // Part 2: tell a time-seeded token from a truly random one.
        int issued = START + rng.randint(0, 600);
        int now = issued + rng.randint(1, 600);
        var weakToken = Lib.Mt19937.keystream(issued, 16);
        var strongToken = rng.bytes(16); // stands in for a token from a real random source

        return new Lib.Result(String.valueOf(found), Lib.obj(
            "ciphertext", Lib.hex(ct),
            "prefix_len", prefix.length,
            "known", KNOWN,
            "seed", found,
            "seeds_tried", found + 1,
            "correct", found == seed,
            "plaintext", Lib.hex(plaintext),
            "tokens", List.of(
                Lib.obj("token", Lib.hex(weakToken), "seed", timeSeedOf(weakToken, now), "now", now),
                Lib.obj("token", Lib.hex(strongToken), "seed", timeSeedOf(strongToken, now), "now", now))));
    }
}
