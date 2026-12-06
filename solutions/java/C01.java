/** Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand). */
public final class C01 {
    static final String INPUT =
        "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f"
            + "6e6f7573206d757368726f6f6d";
    static final String ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    static String base64Encode(byte[] data) {
        var out = new StringBuilder();
        for (int i = 0; i < data.length; i += 3) {
            int len = Math.min(3, data.length - i);
            int n = 0; // 24 bits, missing bytes are zeros
            for (int j = 0; j < 3; j++) n = n << 8 | (j < len ? data[i + j] & 0xff : 0);
            for (int j = 0; j < 4; j++) {
                out.append(j <= len ? ALPHABET.charAt(n >> (18 - 6 * j) & 63) : '='); // '=' padding
            }
        }
        return out.toString();
    }

    public static Lib.Result solve() {
        var raw = Lib.unhex(INPUT);
        var b64 = base64Encode(raw);
        return new Lib.Result(b64, Lib.obj("input_hex", INPUT, "base64", b64));
    }
}
