//! Challenge 50 — Hashing with CBC-MAC.
//!
//! With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
//! We write the new script, then add one "glue" block that steers the chain back into the state
//! the original script starts from, and append the original script after it.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const key = "YELLOW SUBMARINE";
const original = "alert('MZA who was that?');\n";
const target = "296b8d7cb78a243dda4d0a61d33bbdd1";
const payload = "alert('Ayo, the Wu is back!');//";
const line_breakers = [_]u8{ 0x0A, 0x0D, 0xE2 }; // LF, CR and the lead byte of U+2028/U+2029 would end the comment

fn cbcMac(a: lib.Allocator, message: []const u8) ![]const u8 {
    const out = try lib.cbcEncrypt(a, key, &@as(lib.Block, @splat(0)), try lib.pkcs7Pad(a, message, 16));
    return out[out.len - 16 ..];
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    // The glue block lands inside a // comment, so it must not contain a line break.
    // Vary a counter in the comment until it does not.
    var tries: usize = 0;
    var prefix: []const u8 = undefined;
    var glue: []const u8 = undefined;
    while (true) {
        prefix = try std.fmt.allocPrint(a, payload ++ "{d:0>16}", .{tries}); // exactly three blocks
        const chain = try lib.cbcEncrypt(a, key, &@as(lib.Block, @splat(0)), prefix);
        glue = try lib.xor(a, chain[chain.len - 16 ..], original[0..16]); // from the new script's state to the original's
        tries += 1;
        if (std.mem.findAny(u8, glue, &line_breakers) == null) break;
    }
    const forged = try std.mem.concat(a, u8, &.{ prefix, glue, original[16..] });

    const mac = try lib.hex(a, try cbcMac(a, forged));
    return .{ .answer = mac, .data = try json.from(a, .{
        .original = original,
        .original_mac = try lib.hex(a, try cbcMac(a, original)),
        .target = target,
        .tries = tries,
        .forged_blocks = try lib.hexBlocks(a, forged),
        .glue_block = prefix.len / 16,
        .forged_mac = mac,
        .match = std.mem.eql(u8, mac, target),
    }) };
}
