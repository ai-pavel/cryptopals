/**
 * Challenge 51 — Compression Ratio Side-Channel Attacks.
 *
 * The request is compressed before it is encrypted, and encryption does not hide length. If our
 * injected text repeats part of the secret cookie, the request compresses better and gets shorter.
 * Guessing the cookie one character at a time and watching the length reveals it.
 */
object C51 {
    const val SESSION_ID = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE="
    const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    // Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
    // bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
    private val SHIFTERS = String(CharArray(128) { i -> (144 + if (i < 112) i * 37 % 112 else ((i - 112) * 41 + 3) % 112).toChar() })
    const val PROBE = "~" // a character that cannot be the next cookie character: the size of a wrong guess
    const val MAX_LEN = 64

    fun request(payload: String): ByteArray =
        ("POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=$SESSION_ID\r\n" +
            "Content-Length: ${payload.length}\r\n\r\n$payload").toByteArray(Charsets.ISO_8859_1)

    /** The victim: compresses and encrypts a request with our payload; we only see the length. */
    class Oracle(private val rng: Rng, private val stream: Boolean) {
        var calls = 0
            private set

        fun size(payload: String): Int {
            calls++
            val packed = Deflate.compress(request(payload))
            val key = rng.bytes(16) // a fresh key and IV for every request
            return if (stream) ctr(key, 0, packed).size else cbcEncrypt(key, rng.bytes(16), pkcs7Pad(packed)).size
        }
    }

    /** Recovers the cookie one character at a time; returns it with one trace entry per character. */
    fun recover(oracle: Oracle): Pair<String, List<Map<String, Any?>>> {
        var known = ""
        val steps = mutableListOf<Map<String, Any?>>()
        while (known.length < MAX_LEN) {
            val base = "sessionid=$known"
            var winner: Char? = null
            var previous = -1
            for (shift in SHIFTERS.indices) {
                val pad = SHIFTERS.take(shift)
                val wrong = oracle.size(pad + base + PROBE)
                val crossed = wrong > previous
                previous = wrong
                if (!crossed) continue // a wrong guess still fits in the same number of blocks: no signal here
                // A wrong guess has just spilled into a new byte or block; the right one may still fit.
                val sizes = ALPHABET.map { oracle.size(pad + base + it) }
                val low = sizes.min()
                if (low < wrong && sizes.count { it == low } == 1) {
                    winner = ALPHABET[sizes.indexOf(low)]
                    known += winner
                    steps += mapOf("pos" to known.length - 1, "char" to winner.toString(), "shift" to shift,
                        "size" to low, "wrong_size" to wrong)
                    break
                }
            }
            if (winner == null) break                           // nothing stands out: the cookie has ended
            if (winner == '=' && known.length % 4 == 0) break   // base64 padding marks the end
        }
        return known to steps
    }

    fun solve(): Solution {
        val rng = Rng(51)
        val results = listOf("stream", "cbc").associateWith { mode ->
            val oracle = Oracle(rng, mode == "stream")
            val (found, steps) = recover(oracle)
            mapOf("recovered" to found, "correct" to (found == SESSION_ID), "queries" to oracle.calls, "steps" to steps)
        }

        return Solution(results.getValue("stream")["recovered"] as String, mapOf(
            "request_len" to request("").size,
            "compressed_len" to Deflate.compress(request("")).size,
            "alphabet" to ALPHABET.length,
            "stream" to results["stream"],
            "cbc" to results["cbc"],
        ))
    }
}
