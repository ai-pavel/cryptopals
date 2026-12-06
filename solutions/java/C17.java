import java.util.ArrayList;
import java.util.Map;

/**
 * Challenge 17 — The CBC padding oracle.
 *
 * The server only says whether the padding of a decrypted message is valid. That single bit is
 * enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
 */
public final class C17 {
    private static final Lib.Rng RNG = new Lib.Rng(17);
    private static final byte[] KEY = RNG.bytes(16);

    record Message(byte[] iv, byte[] ct, int pick) {}

    static Message encryptOne() {
        var lines = Lib.readBase64Lines("data/17.txt");
        int pick = RNG.randint(0, lines.size() - 1);
        var iv = RNG.bytes(16);
        return new Message(iv, Lib.cbcEncrypt(KEY, iv, Lib.pkcs7Pad(lines.get(pick))), pick);
    }

    /** The oracle: everything the attacker ever learns. */
    static boolean paddingOk(byte[] iv, byte[] ct) {
        try {
            Lib.pkcs7Unpad(Lib.cbcDecrypt(KEY, iv, ct));
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public static Lib.Result solve() {
        var message = encryptOne();
        var chain = new ArrayList<byte[]>();
        chain.add(message.iv());
        chain.addAll(Lib.blocks(message.ct()));
        var steps = new ArrayList<Map<String, Object>>();
        var padded = new byte[message.ct().length];
        int queries = 0;

        for (int b = 1; b < chain.size(); b++) {
            byte[] prev = chain.get(b - 1), target = chain.get(b);
            var inter = new int[16]; // AES^-1(target): what the cipher outputs before the CBC XOR
            for (int pos = 15; pos >= 0; pos--) {
                int pad = 16 - pos;
                // Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
                var forged = new byte[16];
                for (int j = pos + 1; j < 16; j++) forged[j] = (byte) (inter[j] ^ pad);
                int guess = 0, tries = 0;
                for (; guess < 256; guess++) {
                    forged[pos] = (byte) guess;
                    tries++;
                    if (!paddingOk(forged, target)) continue;
                    if (pos == 15) {
                        // "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
                        forged[14] ^= (byte) 0xFF;
                        tries++;
                        boolean stillOk = paddingOk(forged, target);
                        forged[14] ^= (byte) 0xFF;
                        if (!stillOk) continue;
                    }
                    break;
                }
                queries += tries;
                inter[pos] = guess ^ pad;
                int prevByte = prev[pos] & 0xff;
                steps.add(Lib.obj("block", b - 1, "pos", pos, "pad", pad, "guess", guess, "tries", tries,
                    "inter", inter[pos], "prev", prevByte, "byte", inter[pos] ^ prevByte));
                padded[(b - 1) * 16 + pos] = (byte) (inter[pos] ^ prevByte);
            }
        }

        var text = Lib.text(Lib.pkcs7Unpad(padded));
        return new Lib.Result(text, Lib.obj(
            "picked", message.pick(),
            "iv", Lib.hex(message.iv()),
            "blocks", Lib.hexBlocks(message.ct()),
            "steps", steps,
            "queries", queries,
            "padded", Lib.hex(padded),
            "plaintext", text));
    }
}
