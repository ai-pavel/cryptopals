//! DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43.
const std = @import("std");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const hashes = @import("hashes.zig");

const Big = bm.Big;

const p_hex =
    "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76" ++
    "c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232" ++
    "c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1";
const q_hex = "f4f47f05794b256174bba6e9b396a7707e563c5b";
const g_hex =
    "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389" ++
    "b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88" ++
    "7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291";

pub const Signature = struct { r: Big, s: Big };

pub const Params = struct {
    p: Big,
    q: Big,
    g: Big,

    pub fn init(a: lib.Allocator) !Params {
        return .{ .p = try bm.fromHex(a, p_hex), .q = try bm.fromHex(a, q_hex), .g = try bm.fromHex(a, g_hex) };
    }

    /// Signs the hash h with private key x and nonce k. strict = false skips the r != 0 check.
    pub fn sign(self: Params, a: lib.Allocator, x: Big, h: Big, k: Big, g: Big, strict: bool) !Signature {
        const r = try bm.mod(a, try bm.powMod(a, g, k, self.p), self.q);
        const s = try bm.mod(a, try bm.mul(a, try bm.invMod(a, k, self.q), try bm.add(a, h, try bm.mul(a, x, r))), self.q);
        if (strict and (r.eqlZero() or s.eqlZero())) return error.UnusableNonce;
        return .{ .r = r, .s = s };
    }

    /// strict = false models an implementation that forgets to check 0 < r < q.
    pub fn verify(self: Params, a: lib.Allocator, y: Big, h: Big, sig: Signature, g: Big, strict: bool) !bool {
        const in_range = bm.cmp(sig.r, 0) == .gt and bm.cmp(sig.r, self.q) == .lt and
            bm.cmp(sig.s, 0) == .gt and bm.cmp(sig.s, self.q) == .lt;
        if (strict and !in_range) return false;
        const w = try bm.invMod(a, sig.s, self.q);
        const gu = try bm.powMod(a, g, try bm.mod(a, try bm.mul(a, h, w), self.q), self.p);
        const yu = try bm.powMod(a, y, try bm.mod(a, try bm.mul(a, sig.r, w), self.q), self.p);
        const v = try bm.mod(a, try bm.mod(a, try bm.mul(a, gu, yu), self.p), self.q);
        return bm.eql(v, sig.r);
    }

    /// x = (s*k - h) / r mod q: knowing one nonce gives away the private key.
    pub fn keyFromNonce(self: Params, a: lib.Allocator, h: Big, sig: Signature, k: Big) !Big {
        const top = try bm.sub(a, try bm.mul(a, sig.s, k), h);
        return bm.mod(a, try bm.mul(a, top, try bm.invMod(a, sig.r, self.q)), self.q);
    }
};

pub fn digest(a: lib.Allocator, message: []const u8) !Big {
    return bm.fromBytes(a, &try hashes.sha1(a, message));
}

/// SHA-1 of the key written as lowercase hex text, as the challenge defines it.
pub fn fingerprint(a: lib.Allocator, x: Big) ![]u8 {
    return lib.hex(a, &try hashes.sha1(a, try bm.hexnum(a, x)));
}
