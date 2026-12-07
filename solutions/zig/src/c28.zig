//! Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message).
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const hashes = @import("hashes.zig");

const message = "transfer 100 coins to alice";

const Mac = struct {
    key: []const u8,

    fn tag(self: Mac, a: lib.Allocator, msg: []const u8) ![20]u8 {
        return hashes.sha1(a, try std.mem.concat(a, u8, &.{ self.key, msg }));
    }

    fn verify(self: Mac, a: lib.Allocator, msg: []const u8, t: [20]u8) !bool {
        return std.mem.eql(u8, &try self.tag(a, msg), &t);
    }
};

const Check = struct { case: []const u8, message: []const u8, tag: []const u8, valid: bool };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(28);
    const mac: Mac = .{ .key = try rng.bytes(a, 16) };
    const tag = try mac.tag(a, message);
    const tampered = try std.mem.replaceOwned(u8, a, message, "100", "900");
    // Without the key the best an outsider can do is hash the message alone.
    const keyless = try hashes.sha1(a, tampered);
    const checks = [_]Check{
        .{ .case = "original", .message = message, .tag = try lib.hex(a, &tag), .valid = try mac.verify(a, message, tag) },
        .{ .case = "tampered_message", .message = tampered, .tag = try lib.hex(a, &tag), .valid = try mac.verify(a, tampered, tag) },
        .{ .case = "tag_without_key", .message = tampered, .tag = try lib.hex(a, &keyless), .valid = try mac.verify(a, tampered, keyless) },
    };
    return .{ .answer = try lib.hex(a, &tag), .data = try json.from(a, .{
        .test_vector = .{
            .input = "abc",
            .sha1 = try lib.hex(a, &try hashes.sha1(a, "abc")),
            .expected = "a9993e364706816aba3e25717850c26c9cd0d89d",
        },
        .key_len = mac.key.len,
        .checks = @as([]const Check, &checks),
    }) };
}
