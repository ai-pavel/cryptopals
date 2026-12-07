//! Challenge 30 — Break an MD4 keyed MAC using length extension.
//!
//! The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const hashes = @import("hashes.zig");
const c29 = @import("c29.zig");

const message = c29.message;
const extra = c29.extra;

const Server = struct {
    key: []const u8,

    fn init(a: lib.Allocator) !Server {
        var rng = lib.Rng.init(30);
        return .{ .key = try rng.bytes(a, rng.randint(4, 24)) };
    }

    fn tag(self: Server, a: lib.Allocator, msg: []const u8) ![16]u8 {
        return hashes.md4(a, try std.mem.concat(a, u8, &.{ self.key, msg }));
    }

    fn verify(self: Server, a: lib.Allocator, msg: []const u8, t: [16]u8) !bool {
        return std.mem.eql(u8, &try self.tag(a, msg), &t);
    }
};

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const server = try Server.init(a);
    const tag = try server.tag(a, message);
    const registers = hashes.registers(4, tag, .little);

    var steps: std.ArrayList(c29.Step) = .empty;
    var forged_message: []const u8 = "";
    var forged_tag: [16]u8 = undefined;
    for (0..33) |key_len| {
        const glue = try hashes.mdPadding(a, key_len + message.len, .little);
        const candidate = try std.mem.concat(a, u8, &.{ message, glue, extra });
        const new_tag = try hashes.md4Resume(a, extra, registers, key_len + message.len + glue.len);
        const ok = try server.verify(a, candidate, new_tag);
        try steps.append(a, .{ .key_len = key_len, .glue_len = glue.len, .tag = try lib.hex(a, &new_tag), .valid = ok });
        if (ok) {
            forged_message = candidate;
            forged_tag = new_tag;
            break;
        }
    } else return error.KeyLengthNotFound;

    const key_len = steps.items[steps.items.len - 1].key_len;
    return .{ .answer = try lib.hex(a, &forged_tag), .data = try json.from(a, .{
        .test_vector = .{
            .input = "abc",
            .md4 = try lib.hex(a, &try hashes.md4(a, "abc")),
            .expected = "a448017aaf21d8525fc10ae87aa6729d",
        },
        .message = message,
        .extra = extra,
        .original_tag = try lib.hex(a, &tag),
        .registers = registers,
        .steps = steps.items,
        .key_len = key_len,
        .key_len_correct = key_len == server.key.len,
        .forged_message = try lib.hex(a, forged_message),
        .forged_tag = try lib.hex(a, &forged_tag),
        .accepted = try server.verify(a, forged_message, forged_tag),
    }) };
}
