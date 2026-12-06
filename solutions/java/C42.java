import java.math.BigInteger;
import java.util.Arrays;

/**
 * Challenge 42 — Bleichenbacher's e=3 RSA Attack.
 *
 * A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
 * that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
 * take an ordinary cube root: no private key is involved.
 */
public final class C42 {
    static final byte[] MESSAGE = Lib.bytes("hi mom");
    static final byte[] ASN1_SHA1 = Lib.unhex("3021300906052b0e03021a05000414");
    static final int SIZE = 128; // bytes in a 1024-bit modulus

    /** ASN.1 HASH: what must follow the 00 separator. */
    static byte[] digestInfo(byte[] message) {
        return Lib.concat(ASN1_SHA1, Hashes.sha1(message));
    }

    static byte[] block(BigInteger n, BigInteger signature) {
        return BigMath.toBytes(signature.modPow(BigMath.THREE, n), SIZE);
    }

    static boolean sloppyVerify(BigInteger n, byte[] message, BigInteger signature) {
        var block = block(n, signature);
        if (block[0] != 0 || block[1] != 1) return false;
        int i = 2;
        while (i < SIZE && block[i] == (byte) 0xFF) i++;
        if (i == 2 || i == SIZE || block[i] != 0) return false;
        var expected = digestInfo(message);
        int end = Math.min(i + 1 + expected.length, SIZE);
        return Arrays.equals(block, i + 1, end, expected, 0, expected.length); // the bug: ignores what follows
    }

    static boolean strictVerify(BigInteger n, byte[] message, BigInteger signature) {
        return Arrays.equals(block(n, signature), padded(message));
    }

    /** The only correct block: 00 01 FF ... FF 00 ASN.1 HASH, with the hash at the very end. */
    static byte[] padded(byte[] message) {
        var tail = Lib.concat(new byte[] {0}, digestInfo(message));
        var ff = new byte[SIZE - 2 - tail.length];
        Arrays.fill(ff, (byte) 0xFF);
        return Lib.concat(new byte[] {0, 1}, ff, tail);
    }

    public static Lib.Result solve() {
        var key = BigMath.rsaKeygen(new Lib.Rng(42), 512);
        var n = key.n();

        var prefix = Lib.concat(new byte[] {0, 1, (byte) 0xFF, 0}, digestInfo(MESSAGE));
        var target = BigMath.fromBytes(Arrays.copyOf(prefix, SIZE)); // zero-filled to the full size
        var forged = BigMath.icbrt(target).add(BigInteger.ONE); // the next integer up: its cube keeps the prefix intact
        var cube = forged.pow(3);

        var real = BigMath.fromBytes(padded(MESSAGE)).modPow(key.d(), n);
        boolean accepted = sloppyVerify(n, MESSAGE, forged);
        return new Lib.Result(String.valueOf(accepted), Lib.obj(
            "message", Lib.text(MESSAGE),
            "digest", Lib.hex(Hashes.sha1(MESSAGE)),
            "prefix", Lib.hex(prefix),
            "forged", BigMath.hexnum(forged),
            "cubed", Lib.hex(BigMath.toBytes(cube, SIZE)),
            "garbage_len", SIZE - prefix.length,
            "wraps_modulus", cube.compareTo(n) >= 0,
            "sloppy_accepts_forged", accepted,
            "strict_accepts_forged", strictVerify(n, MESSAGE, forged),
            "strict_accepts_real", strictVerify(n, MESSAGE, real)));
    }
}
