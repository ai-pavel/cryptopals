//! Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand).
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const input = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f" ++
    "6e6f7573206d757368726f6f6d";
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64Encode(a: lib.Allocator, data: []const u8) ![]u8 {
    const out = try a.alloc(u8, (data.len + 2) / 3 * 4);
    var i: usize = 0;
    while (i < data.len) : (i += 3) {
        const chunk = data[i..@min(i + 3, data.len)];
        var n: u24 = 0; // 24 bits, missing bytes are zero
        for (chunk, 0..) |b, j| n |= @as(u24, b) << @intCast(16 - 8 * j);
        const chars = out[i / 3 * 4 ..][0..4];
        for (chars, 0..) |*c, j| c.* = alphabet[(n >> @intCast(18 - 6 * j)) & 63];
        @memset(chars[chunk.len + 1 ..], '='); // '=' padding
    }
    return out;
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const raw = try lib.unhex(a, input);
    const b64 = try base64Encode(a, raw);
    return .{ .answer = b64, .data = try json.from(a, .{ .input_hex = input, .base64 = b64 }) };
}
