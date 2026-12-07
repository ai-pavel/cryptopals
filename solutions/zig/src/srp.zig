//! Secure Remote Password (SRP), shared by challenges 36 and 37.
//!
//! Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
//! digest as a big-endian number.
const std = @import("std");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const Big = bm.Big;
pub const g = bm.nist_g;
pub const k = 3;

pub fn modulus(a: lib.Allocator) !Big {
    return bm.fromHex(a, bm.nist_p_hex);
}

pub fn hashInt(a: lib.Allocator, parts: []const []const u8) !Big {
    return bm.fromBytes(a, &bm.sha256(try std.mem.concat(a, u8, parts)));
}

/// The decimal text of a number.
pub fn dec(a: lib.Allocator, n: Big) ![]u8 {
    return n.toString(a, 10, .lower);
}

/// HMAC-SHA256(SHA256(S), salt): the proof that both sides share S.
pub fn proofFor(a: lib.Allocator, s: Big, salt: []const u8) ![32]u8 {
    return bm.hmacSha256(&bm.sha256(try dec(a, s)), salt);
}

/// Stores a salt and a verifier v = g^x, never the password.
pub const Server = struct {
    rng: *lib.Rng,
    n: Big,
    salt: []const u8,
    v: Big,
    big_a: Big = undefined,
    b: Big = undefined,
    big_b: Big = undefined,
    s: Big = undefined,

    pub fn init(a: lib.Allocator, rng: *lib.Rng, password: []const u8) !Server {
        const n = try modulus(a);
        const salt = try rng.bytes(a, 16);
        const x = try hashInt(a, &.{ salt, password });
        return .{ .rng = rng, .n = n, .salt = salt, .v = try bm.powMod(a, g, x, n) };
    }

    pub const Hello = struct { salt: []const u8, big_b: Big };

    /// Receives A, answers with the salt and B = k*v + g^b.
    pub fn hello(self: *Server, a: lib.Allocator, big_a: Big) !Hello {
        self.big_a = big_a;
        self.b = try bm.randBelow(a, self.rng, self.n);
        self.big_b = try bm.mod(a, try bm.add(a, try bm.mul(a, k, self.v), try bm.powMod(a, g, self.b, self.n)), self.n);
        return .{ .salt = self.salt, .big_b = self.big_b };
    }

    pub fn check(self: *Server, a: lib.Allocator, proof: [32]u8) !bool {
        const u = try hashInt(a, &.{ try dec(a, self.big_a), try dec(a, self.big_b) });
        const base = try bm.mul(a, self.big_a, try bm.powMod(a, self.v, u, self.n));
        self.s = try bm.powMod(a, base, self.b, self.n);
        return std.mem.eql(u8, &try proofFor(a, self.s, self.salt), &proof);
    }
};

pub const ClientProof = struct { proof: [32]u8, s: Big };

/// The honest client's side: returns the HMAC it sends and the secret S it computed.
pub fn clientProof(a: lib.Allocator, n: Big, salt: []const u8, password: []const u8, secret: Big, big_a: Big, big_b: Big) !ClientProof {
    const u = try hashInt(a, &.{ try dec(a, big_a), try dec(a, big_b) });
    const x = try hashInt(a, &.{ salt, password });
    const base = try bm.sub(a, big_b, try bm.mul(a, k, try bm.powMod(a, g, x, n)));
    const s = try bm.powMod(a, base, try bm.add(a, secret, try bm.mul(a, u, x)), n);
    return .{ .proof = try proofFor(a, s, salt), .s = s };
}
