//! Challenge 29 — Break a SHA-1 keyed MAC using length extension.
//!
//! A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
//! a valid MAC for key || message || padding || extra without ever knowing the key.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const hashes = @import("hashes.zig");

pub const message = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
pub const extra = ";admin=true";

const Server = struct {
    key: []const u8, // the attacker knows neither the key nor its length

    fn init(a: lib.Allocator) !Server {
        var rng = lib.Rng.init(29);
        return .{ .key = try rng.bytes(a, rng.randint(4, 24)) };
    }

    fn tag(self: Server, a: lib.Allocator, msg: []const u8) ![20]u8 {
        return hashes.sha1(a, try std.mem.concat(a, u8, &.{ self.key, msg }));
    }

    fn verify(self: Server, a: lib.Allocator, msg: []const u8, t: [20]u8) !bool {
        return std.mem.eql(u8, &try self.tag(a, msg), &t);
    }
};

pub const Step = struct { key_len: usize, glue_len: usize, tag: []const u8, valid: bool };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const server = try Server.init(a);
    const tag = try server.tag(a, message);
    const registers = hashes.registers(5, tag, .big); // the digest is the internal state a..e

    var steps: std.ArrayList(Step) = .empty;
    var forged_message: []const u8 = "";
    var forged_tag: [20]u8 = undefined;
    for (0..33) |key_len| {
        // The padding the server's hash already absorbed.
        const glue = try hashes.mdPadding(a, key_len + message.len, .big);
        const candidate = try std.mem.concat(a, u8, &.{ message, glue, extra });
        const new_tag = try hashes.sha1Resume(a, extra, registers, key_len + message.len + glue.len);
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
