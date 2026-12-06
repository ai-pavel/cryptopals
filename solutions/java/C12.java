import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

/**
 * Challenge 12 — Byte-at-a-time ECB decryption (Simple).
 *
 * The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
 * byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
 */
public final class C12 {
    static final byte[] SECRET = Base64.getDecoder().decode(
        "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg"
            + "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq"
            + "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg"
            + "YnkK");
    private static final byte[] KEY = new Lib.Rng(12).bytes(16);

    static byte[] oracle(byte[] data) {
        return Lib.ecbEncrypt(KEY, Lib.pkcs7Pad(Lib.concat(data, SECRET)));
    }

    /** n bytes of 'A'. */
    static byte[] filler(int n) {
        return Lib.bytes("A".repeat(n));
    }

    /** The dictionary of all 256 candidate blocks: the known tail followed by each possible byte. */
    static byte[] dictionary(byte[] tail) {
        var out = new ByteArrayOutputStream();
        for (int c = 0; c < 256; c++) {
            out.writeBytes(tail);
            out.write(c);
        }
        return out.toByteArray();
    }

    public static Lib.Result solve() {
        // 1. Block size and secret length: grow the input until the ciphertext gets longer.
        int base = oracle(new byte[0]).length;
        var probe = new ArrayList<Map<String, Object>>();
        probe.add(Lib.obj("n", 0, "len", base));
        int n = 0, len = base;
        while (len == base) {
            n++;
            len = oracle(filler(n)).length;
            probe.add(Lib.obj("n", n, "len", len));
        }
        int blockSize = len - base;
        int secretLen = base - n;

        // 2. Confirm ECB: identical input blocks must give identical output blocks.
        boolean isEcb = Lib.countRepeats(oracle(filler(3 * blockSize))) > 0;

        // 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
        //    followed by the padding that puts the unknown byte at the end of a block.
        var recovered = new byte[secretLen];
        var steps = new ArrayList<Map<String, Object>>();
        for (int i = 0; i < secretLen; i++) {
            int pad = blockSize - 1 - i % blockSize;
            var known = Lib.concat(filler(pad), Arrays.copyOf(recovered, i));
            // the 15 known bytes before the unknown one
            var tail = Arrays.copyOfRange(known, known.length - (blockSize - 1), known.length);
            var out = Lib.hexBlocks(oracle(Lib.concat(dictionary(tail), filler(pad))));
            var target = out.get(256 + i / blockSize);
            int found = out.indexOf(target); // which candidate block equals the target block
            recovered[i] = (byte) found;
            steps.add(Lib.obj("i", i, "pad", pad, "block", i / blockSize,
                "tail", Lib.hex(tail), "target", target, "byte", found));
        }

        var text = Lib.text(recovered);
        return new Lib.Result(text.split("\n", 2)[0], Lib.obj(
            "probe", probe,
            "block_size", blockSize,
            "secret_len", secretLen,
            "is_ecb", isEcb,
            "steps", steps,
            "recovered", text));
    }
}
