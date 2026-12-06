/** Challenge 2 — Fixed XOR. */
public final class C02 {
    static final String A = "1c0111001f010100061a024b53535009181c";
    static final String B = "686974207468652062756c6c277320657965";

    public static Lib.Result solve() {
        byte[] a = Lib.unhex(A), b = Lib.unhex(B);
        var out = new byte[Math.min(a.length, b.length)];
        for (int i = 0; i < out.length; i++) out[i] = (byte) (a[i] ^ b[i]);
        var hex = Lib.hex(out);
        return new Lib.Result(hex, Lib.obj("a", A, "b", B, "out", hex));
    }
}
