import java.util.ArrayList;
import java.util.Map;

/**
 * Challenge 11 — An ECB/CBC detection oracle.
 *
 * The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
 * identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
 */
public final class C11 {
    static final int TRIALS = 16;
    // Long enough to give two identical blocks after any 5-10 byte prefix.
    static final byte[] PROBE = Lib.bytes("A".repeat(48));

    /** The ciphertext and, for checking only, what the oracle secretly did. */
    record Sealed(byte[] ct, String mode, int prefixLen, int suffixLen) {}

    static Sealed oracle(Lib.Rng rng, byte[] data) {
        var key = rng.bytes(16);
        var prefix = rng.bytes(rng.randint(5, 10));
        var suffix = rng.bytes(rng.randint(5, 10));
        var padded = Lib.pkcs7Pad(Lib.concat(prefix, data, suffix));
        if (rng.randint(0, 1) == 0) {
            return new Sealed(Lib.ecbEncrypt(key, padded), "ECB", prefix.length, suffix.length);
        }
        var iv = rng.bytes(16);
        return new Sealed(Lib.cbcEncrypt(key, iv, padded), "CBC", prefix.length, suffix.length);
    }

    static String detect(byte[] ct) {
        return Lib.countRepeats(ct) > 0 ? "ECB" : "CBC";
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(11);
        var steps = new ArrayList<Map<String, Object>>();
        int correct = 0;
        for (int trial = 1; trial <= TRIALS; trial++) {
            var sealed = oracle(rng, PROBE);
            var guess = detect(sealed.ct());
            if (guess.equals(sealed.mode())) correct++;
            steps.add(Lib.obj(
                "trial", trial,
                "mode", sealed.mode(),
                "prefix_len", sealed.prefixLen(),
                "suffix_len", sealed.suffixLen(),
                "blocks", Lib.hexBlocks(sealed.ct()),
                "repeats", Lib.countRepeats(sealed.ct()),
                "guess", guess));
        }
        return new Lib.Result(correct + "/" + TRIALS,
            Lib.obj("probe_len", PROBE.length, "steps", steps, "correct", correct));
    }
}
