import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Challenge 51 — Compression Ratio Side-Channel Attacks.
 *
 * The request is compressed before it is encrypted, and encryption does not hide length. If our
 * injected text repeats part of the secret cookie, the request compresses better and gets shorter.
 * Guessing the cookie one character at a time and watching the length reveals it.
 */
public final class C51 {
    static final String SESSION_ID = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=";
    static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    // Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
    // bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
    static final String SHIFTERS;
    static final String PROBE = "~"; // a character that cannot be the next cookie character: the size of a wrong guess
    static final int MAX_LEN = 64;

    static {
        var sb = new StringBuilder();
        for (int i = 0; i < 128; i++) sb.append((char) (144 + (i < 112 ? i * 37 % 112 : ((i - 112) * 41 + 3) % 112)));
        SHIFTERS = sb.toString();
    }

    static byte[] request(String payload) {
        return ("POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=" + SESSION_ID + "\r\n"
            + "Content-Length: " + payload.length() + "\r\n\r\n" + payload).getBytes(StandardCharsets.ISO_8859_1);
    }

    /** The victim: compresses and encrypts a request with our payload; we only see the length. */
    static final class Oracle {
        private final Lib.Rng rng;
        private final boolean stream;
        int calls;

        Oracle(Lib.Rng rng, boolean stream) {
            this.rng = rng;
            this.stream = stream;
        }

        int size(String payload) {
            calls++;
            var packed = Deflate.compress(request(payload));
            var key = rng.bytes(16); // a fresh key and IV for every request
            if (stream) return Lib.ctr(key, 0, packed).length;
            return Lib.cbcEncrypt(key, rng.bytes(16), Lib.pkcs7Pad(packed)).length;
        }
    }

    /** Recovers the cookie one character at a time; adds one trace entry per character to steps. */
    static String recover(Oracle oracle, List<Map<String, Object>> steps) {
        var known = "";
        while (known.length() < MAX_LEN) {
            var base = "sessionid=" + known;
            int winner = -1, previous = -1;
            for (int shift = 0; shift < SHIFTERS.length() && winner < 0; shift++) {
                var pad = SHIFTERS.substring(0, shift);
                int wrong = oracle.size(pad + base + PROBE);
                boolean crossed = wrong > previous;
                previous = wrong;
                if (!crossed) continue; // a wrong guess still fits in the same number of blocks: no signal here
                // A wrong guess has just spilled into a new byte or block; the right one may still fit.
                int low = Integer.MAX_VALUE, lowest = 0, best = 0;
                for (int c = 0; c < ALPHABET.length(); c++) {
                    int size = oracle.size(pad + base + ALPHABET.charAt(c));
                    if (size < low) {
                        low = size;
                        lowest = 0;
                        best = c;
                    }
                    if (size == low) lowest++;
                }
                if (low < wrong && lowest == 1) {
                    winner = ALPHABET.charAt(best);
                    known += (char) winner;
                    steps.add(Lib.obj("pos", known.length() - 1, "char", String.valueOf((char) winner),
                        "shift", shift, "size", low, "wrong_size", wrong));
                }
            }
            if (winner < 0) break;                                    // nothing stands out: the cookie has ended
            if (winner == '=' && known.length() % 4 == 0) break;      // base64 padding marks the end
        }
        return known;
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(51);
        var results = Lib.obj();
        var answer = "";
        for (var mode : List.of("stream", "cbc")) {
            var oracle = new Oracle(rng, mode.equals("stream"));
            var steps = new ArrayList<Map<String, Object>>();
            var found = recover(oracle, steps);
            if (answer.isEmpty()) answer = found;
            results.put(mode, Lib.obj(
                "recovered", found, "correct", found.equals(SESSION_ID), "queries", oracle.calls, "steps", steps));
        }

        return new Lib.Result(answer, Lib.obj(
            "request_len", request("").length,
            "compressed_len", Deflate.compress(request("")).length,
            "alphabet", ALPHABET.length(),
            "stream", results.get("stream"),
            "cbc", results.get("cbc")));
    }
}
