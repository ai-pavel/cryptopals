//! Challenge 16 — CBC bitflipping attacks.
//!
//! In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
//! Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
//! (and scrambles plaintext block i-1, which we do not care about).
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const prefix = "comment1=cooking%20MCs;userdata=";
const suffix = ";comment2=%20like%20a%20pound%20of%20bacon";

const Server = struct {
    key: []const u8,
    iv: []const u8,

    fn init(a: lib.Allocator) !Server {
        var rng = lib.Rng.init(16);
        const key = try rng.bytes(a, 16);
        return .{ .key = key, .iv = try rng.bytes(a, 16) };
    }

    fn encrypt(self: Server, a: lib.Allocator, userdata: []const u8) ![]u8 {
        const no_semicolons = try std.mem.replaceOwned(u8, a, userdata, ";", "%3B");
        const quoted = try std.mem.replaceOwned(u8, a, no_semicolons, "=", "%3D");
        const plain = try std.mem.concat(a, u8, &.{ prefix, quoted, suffix });
        return lib.cbcEncrypt(a, self.key, self.iv, try lib.pkcs7Pad(a, plain, 16));
    }

    fn decrypt(self: Server, a: lib.Allocator, ct: []const u8) ![]const u8 {
        return lib.pkcs7Unpad(try lib.cbcDecrypt(a, self.key, self.iv, ct));
    }

    fn isAdmin(self: Server, a: lib.Allocator, ct: []const u8) !bool {
        return std.mem.find(u8, try self.decrypt(a, ct), ";admin=true;") != null;
    }
};

const Step = struct {
    block: usize,
    offset: usize,
    ct_before: u8,
    ct_after: u8,
    pt_before: u8,
    pt_after: u8,
    cipher: []const []const u8,
    plain: []const []const u8,
};

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const server = try Server.init(a);

    // ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
    const userdata = ":admin<true:";
    const original = try server.encrypt(a, userdata);
    const ct = try a.dupe(u8, original);
    const before = try server.decrypt(a, original);

    // The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
    const target_block = prefix.len / 16;
    var steps: [3]Step = undefined;
    for (&steps, [_]usize{ 0, 6, 11 }) |*step, offset| {
        const pos = (target_block - 1) * 16 + offset;
        const old = ct[pos];
        ct[pos] ^= 1;
        const now = try server.decrypt(a, ct);
        step.* = .{
            .block = target_block - 1,
            .offset = offset,
            .ct_before = old,
            .ct_after = ct[pos],
            .pt_before = before[target_block * 16 + offset],
            .pt_after = now[target_block * 16 + offset],
            .cipher = try lib.hexBlocks(a, ct),
            .plain = try lib.hexBlocks(a, now),
        };
    }

    const admin = try server.isAdmin(a, ct);
    return .{ .answer = if (admin) "true" else "false", .data = try json.from(a, .{
        .userdata = userdata,
        .target_block = target_block,
        .cipher = try lib.hexBlocks(a, original),
        .plain = try lib.hexBlocks(a, before),
        .admin_before = try server.isAdmin(a, original),
        .steps = @as([]const Step, &steps),
        .admin_after = admin,
    }) };
}
