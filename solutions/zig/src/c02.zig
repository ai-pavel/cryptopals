//! Challenge 2 — Fixed XOR.
const json = @import("json.zig");
const lib = @import("lib.zig");

const hex_a = "1c0111001f010100061a024b53535009181c";
const hex_b = "686974207468652062756c6c277320657965";

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const out = try lib.xor(a, try lib.unhex(a, hex_a), try lib.unhex(a, hex_b));
    const out_hex = try lib.hex(a, out);
    return .{ .answer = out_hex, .data = try json.from(a, .{ .a = hex_a, .b = hex_b, .out = out_hex }) };
}
