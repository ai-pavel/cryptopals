//! Challenge 20 — Break fixed-nonce CTR statistically.
//!
//! Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
//! key is the keystream, and now every column has a sample from every line.
const json = @import("json.zig");
const lib = @import("lib.zig");

const Column = struct { col: usize, key: u8, correct: bool };

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(20);
    const key = try rng.bytes(a, 16);
    const plaintexts = try lib.readBase64Lines(a, io, "data/20.txt");
    const ciphertexts = try a.alloc([]const u8, plaintexts.len);
    var width: usize = plaintexts[0].len;
    var longest: usize = 0;
    for (ciphertexts, plaintexts) |*c, p| {
        c.* = try lib.ctr(a, key, 0, p);
        width = @min(width, c.len);
        longest = @max(longest, c.len);
    }

    const true_keystream = try lib.ctr(a, key, 0, try lib.zeros(a, width)); // known only for scoring the result
    const keystream = try a.alloc(u8, width);
    const columns = try a.alloc(Column, width);
    const column = try a.alloc(u8, ciphertexts.len);
    var correct_columns: usize = 0;
    for (keystream, columns, 0..) |*k, *entry, col| {
        for (column, ciphertexts) |*b, c| b.* = c[col];
        k.* = lib.bestColumnKey(column, col == 0);
        entry.* = .{ .col = col, .key = k.*, .correct = k.* == true_keystream[col] };
        correct_columns += @intFromBool(entry.correct);
    }

    const recovered = try a.alloc([]const u8, ciphertexts.len);
    for (recovered, ciphertexts) |*r, c| r.* = try lib.xor(a, c, keystream);
    return .{ .answer = try lib.latin1(a, recovered[0]), .data = try json.from(a, .{
        .lines = ciphertexts.len,
        .width = width,
        .longest = longest,
        .columns = columns,
        .recovered = try lib.hexList(a, recovered),
        .correct_columns = correct_columns,
    }) };
}
