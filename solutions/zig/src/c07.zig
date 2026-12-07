//! Challenge 7 — AES in ECB mode: every block is decrypted independently.
const json = @import("json.zig");
const lib = @import("lib.zig");

const key = "YELLOW SUBMARINE";

const Block = struct { ciphertext: []const u8, plaintext: []const u8 };

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    const ct = try lib.readBase64(a, io, "data/7.txt");
    const padded = try lib.ecbDecrypt(a, key, ct);
    const plaintext = padded[0 .. padded.len - padded[padded.len - 1]]; // strip PKCS#7

    const blocks = try a.alloc(Block, ct.len / 16);
    for (blocks, try lib.hexBlocks(a, ct), try lib.hexBlocks(a, padded)) |*block, c, p| {
        block.* = .{ .ciphertext = c, .plaintext = p };
    }
    return .{ .answer = lib.firstLine(plaintext), .data = try json.from(a, .{
        .key = key,
        .blocks = blocks,
        .plaintext = plaintext,
    }) };
}
