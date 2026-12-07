//! Challenge 19 — Break fixed-nonce CTR mode using substitutions.
//!
//! Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
//! keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
//! Columns that only a few long lines reach have too little data — that is where guessing by hand
//! would have to take over.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const Column = struct { col: usize, samples: usize, key: u8, correct: bool };

fn longest(items: []const []const u8) usize {
    var n: usize = 0;
    for (items) |item| n = @max(n, item.len);
    return n;
}

/// Returns the guessed keystream and one trace entry per column.
fn attack(a: lib.Allocator, ciphertexts: []const []const u8, true_keystream: []const u8) !struct { []u8, []Column } {
    const width = longest(ciphertexts);
    const keystream = try a.alloc(u8, width);
    const columns = try a.alloc(Column, width);
    var column: std.ArrayList(u8) = .empty;
    for (keystream, columns, 0..) |*k, *entry, col| {
        column.clearRetainingCapacity();
        for (ciphertexts) |c| {
            if (c.len > col) try column.append(a, c[col]);
        }
        k.* = lib.bestColumnKey(column.items, col == 0);
        entry.* = .{ .col = col, .samples = column.items.len, .key = k.*, .correct = k.* == true_keystream[col] };
    }
    return .{ keystream, columns };
}

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(19);
    const key = try rng.bytes(a, 16);
    const plaintexts = try lib.readBase64Lines(a, io, "data/19.txt");
    const ciphertexts = try a.alloc([]const u8, plaintexts.len);
    for (ciphertexts, plaintexts) |*c, p| c.* = try lib.ctr(a, key, 0, p);
    // Known only for scoring the result.
    const true_keystream = try lib.ctr(a, key, 0, try lib.zeros(a, longest(plaintexts)));

    const keystream, const columns = try attack(a, ciphertexts, true_keystream);
    const recovered = try a.alloc([]const u8, ciphertexts.len);
    var exact_lines: usize = 0;
    for (recovered, ciphertexts, plaintexts) |*r, c, p| {
        r.* = try lib.xor(a, c, keystream);
        if (std.mem.eql(u8, r.*, p)) exact_lines += 1;
    }
    var correct_columns: usize = 0;
    for (columns) |col| correct_columns += @intFromBool(col.correct);

    return .{ .answer = try lib.latin1(a, recovered[0]), .data = try json.from(a, .{
        .ciphertexts = try lib.hexList(a, ciphertexts),
        .columns = columns,
        .recovered = try lib.hexList(a, recovered),
        .correct_columns = correct_columns,
        .exact_lines = exact_lines,
    }) };
}
