import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;

/**
 * Challenge 14 — Byte-at-a-time ECB decryption (Harder).
 *
 * Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
 * We first find how many bytes align our input to a block boundary, then attack as before.
 */
public final class C14 {
    static final int BLOCK = 16;
    private static final byte[] KEY, PREFIX;

    static {
        var rng = new Lib.Rng(14);
        KEY = rng.bytes(16);
        PREFIX = rng.bytes(rng.randint(5, 40));
    }

    static byte[] oracle(byte[] data) {
        return Lib.ecbEncrypt(KEY, Lib.pkcs7Pad(Lib.concat(PREFIX, data, C12.SECRET)));
    }

    /** Index of the first block that equals the next one, or -1. */
    static int firstDouble(byte[] ct) {
        var blocks = Lib.hexBlocks(ct);
        for (int j = 0; j < blocks.size() - 1; j++) {
            if (blocks.get(j).equals(blocks.get(j + 1))) return j;
        }
        return -1;
    }

    public static Lib.Result solve() {
        // 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
        //    The extra bytes beyond 32 are exactly what completes the prefix's last block.
        var probe = new ArrayList<Map<String, Object>>();
        int n = 2 * BLOCK, start = -1;
        for (; n < 3 * BLOCK; n++) {
            start = firstDouble(oracle(C12.filler(n)));
            probe.add(Lib.obj("n", n, "double", start));
            if (start >= 0) break;
        }
        int align = n - 2 * BLOCK; // bytes needed to finish the prefix's last block
        int prefixLen = start * BLOCK - align;

        // 2. Secret length, as in challenge 12 but behind the aligned prefix.
        int base = oracle(C12.filler(align)).length;
        int k = 1;
        while (oracle(C12.filler(align + k)).length == base) k++;
        int secretLen = base - start * BLOCK - k;

        // 3. The challenge 12 attack, with every block index shifted by `start`.
        var recovered = new byte[secretLen];
        var steps = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < secretLen; i++) {
            int pad = BLOCK - 1 - i % BLOCK;
            var known = Lib.concat(C12.filler(pad), Arrays.copyOf(recovered, i));
            var tail = Arrays.copyOfRange(known, known.length - (BLOCK - 1), known.length);
            var query = Lib.concat(C12.filler(align), C12.dictionary(tail), C12.filler(pad));
            var out = Lib.hexBlocks(oracle(query));
            var target = out.get(start + 256 + i / BLOCK);
            int found = out.subList(start, out.size()).indexOf(target);
            recovered[i] = (byte) found;
            steps.add(Lib.obj("i", i, "pad", pad, "block", i / BLOCK,
                "tail", Lib.hex(tail), "target", target, "byte", found));
        }

        var text = Lib.text(recovered);
        return new Lib.Result(text.split("\n", 2)[0], Lib.obj(
            "probe", probe,
            "align", align,
            "start_block", start,
            "prefix_len", prefixLen,
            "prefix_len_correct", prefixLen == PREFIX.length,
            "secret_len", secretLen,
            "steps", steps,
            "recovered", text));
    }
}
