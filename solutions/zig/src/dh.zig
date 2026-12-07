//! A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.
//!
//! Nothing goes over a network: the parties are objects and the attacker sits between their calls.
const std = @import("std");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const hashes = @import("hashes.zig");

const Big = bm.Big;

pub fn sessionKey(a: lib.Allocator, s: Big) ![16]u8 {
    return (try hashes.sha1(a, try bm.toBytes(a, s)))[0..16].*;
}

/// AES-CBC under the key derived from s, with a fresh IV appended.
pub fn seal(a: lib.Allocator, rng: *lib.Rng, s: Big, message: []const u8) ![]u8 {
    const iv = try rng.bytes(a, 16);
    const key = try sessionKey(a, s);
    return std.mem.concat(a, u8, &.{ try lib.cbcEncrypt(a, &key, iv, try lib.pkcs7Pad(a, message, 16)), iv });
}

/// Decrypts a packet; fails if the key is wrong (the padding will be invalid).
pub fn openSealed(a: lib.Allocator, s: Big, packet: []const u8) ![]const u8 {
    const key = try sessionKey(a, s);
    const iv = packet[packet.len - 16 ..];
    return lib.pkcs7Unpad(try lib.cbcDecrypt(a, &key, iv, packet[0 .. packet.len - 16]));
}

pub const Party = struct {
    rng: *lib.Rng,
    p: Big = undefined,
    secret: Big = undefined,
    s: Big = undefined,

    pub fn keygen(self: *Party, a: lib.Allocator, p: Big, g: Big) !Big {
        self.p = p;
        self.secret = try bm.randBelow(a, self.rng, p);
        return bm.powMod(a, g, self.secret, p);
    }

    pub fn finish(self: *Party, a: lib.Allocator, other_public: Big) !void {
        self.s = try bm.powMod(a, other_public, self.secret, self.p);
    }
};
