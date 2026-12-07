//! Challenge 9 — Implement PKCS#7 padding.
const json = @import("json.zig");
const lib = @import("lib.zig");

const message = "YELLOW SUBMARINE";

const Step = struct { len: usize, pad: usize, padded: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const padded = try lib.hex(a, try lib.pkcs7Pad(a, message, 20));
    // For the player: the same message cut to every length, padded to 16-byte blocks.
    var steps: [message.len + 1]Step = undefined;
    for (&steps, 0..) |*step, n| {
        const out = try lib.pkcs7Pad(a, message[0..n], 16);
        step.* = .{ .len = n, .pad = out.len - n, .padded = try lib.hex(a, out) };
    }
    return .{ .answer = padded, .data = try json.from(a, .{
        .message = message,
        .block_size = 20,
        .padded = padded,
        .steps = @as([]const Step, &steps),
    }) };
}
