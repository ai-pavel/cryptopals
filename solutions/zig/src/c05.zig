//! Challenge 5 — Implement repeating-key XOR.
const json = @import("json.zig");
const lib = @import("lib.zig");

const plaintext = "Burning 'em, if you ain't quick and nimble\n" ++
    "I go crazy when I hear a cymbal";
const key = "ICE";

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const ct_hex = try lib.hex(a, try lib.xorRepeat(a, plaintext, key));
    return .{ .answer = ct_hex, .data = try json.from(a, .{
        .plaintext = plaintext,
        .key = key,
        .ciphertext = ct_hex,
    }) };
}
