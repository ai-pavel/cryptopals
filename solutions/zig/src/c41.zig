//! Challenge 41 — Implement unpadded message recovery oracle.
//!
//! Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
//! by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const hashes = @import("hashes.zig");

const Big = bm.Big;
const message = "{ time: 1356304276, social: '555-55-5555' }";

/// Decrypts anything once; remembers hashes of what it has already seen.
const Server = struct {
    key: bm.Key,
    seen: std.ArrayList([20]u8) = .empty,

    fn decrypt(self: *Server, a: lib.Allocator, c: Big) !Big {
        const tag = try hashes.sha1(a, try bm.toBytes(a, c));
        for (self.seen.items) |earlier| {
            if (std.mem.eql(u8, &earlier, &tag)) return error.Replay;
        }
        try self.seen.append(a, tag);
        return bm.rsaDecrypt(a, self.key, c);
    }
};

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(41);
    const key = try bm.rsaKeygen(a, &rng, 256);
    const n = key.n;
    var server: Server = .{ .key = key };
    const c = try bm.powMod(a, try bm.fromBytes(a, message), key.e, n);
    _ = try server.decrypt(a, c); // the legitimate user already sent it

    const rejected = if (server.decrypt(a, c)) |_| false else |err| err == error.Replay;

    const s = try bm.add(a, 2, try bm.randBelow(a, &rng, try bm.sub(a, n, 2)));
    const c_blinded = try bm.mod(a, try bm.mul(a, try bm.powMod(a, s, key.e, n), c), n);
    const p_blinded = try server.decrypt(a, c_blinded);
    const recovered = try bm.toBytes(a, try bm.mod(a, try bm.mul(a, p_blinded, try bm.invMod(a, s, n)), n));

    return .{ .answer = recovered, .data = try json.from(a, .{
        .n = try bm.hexnum(a, n),
        .e = 3,
        .c = try bm.hexnum(a, c),
        .replay_rejected = rejected,
        .s = try bm.hexnum(a, s),
        .c_blinded = try bm.hexnum(a, c_blinded),
        .p_blinded = try bm.hexnum(a, p_blinded),
        .recovered = recovered,
    }) };
}
