//! Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const Line = struct { line: usize, repeats: usize };

/// Cuts a hex line into 32-character pieces, one per 16-byte block.
fn hexBlocks(a: lib.Allocator, line: []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, (line.len + 31) / 32);
    for (out, 0..) |*block, j| block.* = line[j * 32 .. @min(line.len, (j + 1) * 32)];
    return out;
}

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    const lines = try lib.readLines(a, io, "data/8.txt");
    const per_line = try a.alloc(Line, lines.len);
    var win: usize = 0;
    for (lines, per_line, 0..) |line, *entry, i| {
        entry.* = .{ .line = i + 1, .repeats = lib.countDuplicates(try hexBlocks(a, line)) };
        if (entry.repeats > per_line[win].repeats) win = i;
    }
    return .{ .answer = try std.fmt.allocPrint(a, "{d}", .{win + 1}), .data = try json.from(a, .{
        .per_line = per_line,
        .winner = .{ .line = win + 1, .blocks = try hexBlocks(a, lines[win]) },
    }) };
}
