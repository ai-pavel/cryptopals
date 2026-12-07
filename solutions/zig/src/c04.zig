//! Challenge 4 — Detect single-character XOR: find the one encrypted line.
const json = @import("json.zig");
const lib = @import("lib.zig");

const Line = struct { line: usize, key: u8, score: i64 };

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    const lines = try lib.readLines(a, io, "data/4.txt");
    const per_line = try a.alloc(Line, lines.len);
    var win: usize = 0;
    for (lines, per_line, 0..) |line, *entry, i| {
        const best = lib.bestSingle(try lib.unhex(a, line));
        entry.* = .{ .line = i + 1, .key = best.key, .score = best.score };
        if (best.score > per_line[win].score) win = i;
    }
    const key = per_line[win].key;
    const plaintext = try lib.xorSingle(a, try lib.unhex(a, lines[win]), key);
    return .{ .answer = plaintext, .data = try json.from(a, .{
        .per_line = per_line,
        .winner = .{ .line = win + 1, .key = key, .ciphertext = lines[win], .plaintext = plaintext },
    }) };
}
