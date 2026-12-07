//! Challenge 26 — CTR bitflipping.
//!
//! In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
//! plaintext bit — and, unlike CBC, nothing else is damaged.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const prefix = "comment1=cooking%20MCs;userdata=";
const suffix = ";comment2=%20like%20a%20pound%20of%20bacon";
const nonce = 0;

const Server = struct {
    key: []const u8,

    fn encrypt(self: Server, a: lib.Allocator, userdata: []const u8) ![]u8 {
        const no_semicolons = try std.mem.replaceOwned(u8, a, userdata, ";", "%3B");
        const quoted = try std.mem.replaceOwned(u8, a, no_semicolons, "=", "%3D");
        return lib.ctr(a, self.key, nonce, try std.mem.concat(a, u8, &.{ prefix, quoted, suffix }));
    }

    fn decrypt(self: Server, a: lib.Allocator, ct: []const u8) ![]u8 {
        return lib.ctr(a, self.key, nonce, ct);
    }

    fn isAdmin(self: Server, a: lib.Allocator, ct: []const u8) !bool {
        return std.mem.find(u8, try self.decrypt(a, ct), ";admin=true;") != null;
    }
};

const Step = struct {
    pos: usize,
    offset: usize,
    ct_before: u8,
    ct_after: u8,
    pt_before: u8,
    pt_after: u8,
    plain: []const u8,
};

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(26);
    const server: Server = .{ .key = try rng.bytes(a, 16) };

    const userdata = ":admin<true:"; // one bit away from ";admin=true;" and not quoted
    const original = try server.encrypt(a, userdata);
    const ct = try a.dupe(u8, original);
    const before = try server.decrypt(a, original);

    var steps: [3]Step = undefined;
    for (&steps, [_]usize{ 0, 6, 11 }) |*step, offset| {
        const pos = prefix.len + offset; // our data sits right after the known prefix
        const old = ct[pos];
        ct[pos] ^= 1;
        const now = try server.decrypt(a, ct);
        step.* = .{
            .pos = pos,
            .offset = offset,
            .ct_before = old,
            .ct_after = ct[pos],
            .pt_before = before[pos],
            .pt_after = now[pos],
            .plain = try lib.hex(a, now),
        };
    }

    const admin = try server.isAdmin(a, ct);
    return .{ .answer = if (admin) "true" else "false", .data = try json.from(a, .{
        .userdata = userdata,
        .start = prefix.len,
        .cipher = try lib.hex(a, original),
        .plain = try lib.hex(a, before),
        .admin_before = try server.isAdmin(a, original),
        .steps = @as([]const Step, &steps),
        .cipher_after = try lib.hex(a, ct),
        .admin_after = admin,
    }) };
}
