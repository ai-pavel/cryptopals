//! Challenge 6 — Break repeating-key XOR (Vigenère).
//!
//! 1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
//! 2. Each column is a single-byte XOR and is broken as in challenge 3.
const json = @import("json.zig");
const lib = @import("lib.zig");

const KeySize = struct { size: usize, distance: usize };
const KeyByte = struct { pos: usize, key: u8, score: i64 };

/// Average Hamming distance per byte, multiplied by 1000 (an integer).
fn keysizeDistance(ct: []const u8, size: usize) usize {
    const blocks = ct.len / size;
    var total: usize = 0;
    for (0..blocks - 1) |i| {
        total += lib.hamming(ct[i * size ..][0..size], ct[(i + 1) * size ..][0..size]);
    }
    return total * 1000 / ((blocks - 1) * size);
}

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    const ct = try lib.readBase64(a, io, "data/6.txt");

    // Sizes go up, so on equal distances the smaller size stays the best one.
    var keysizes: [39]KeySize = undefined;
    var best: usize = 0;
    for (&keysizes, 2..) |*entry, size| {
        entry.* = .{ .size = size, .distance = keysizeDistance(ct, size) };
        if (entry.distance < keysizes[best].distance) best = size - 2;
    }
    const size = keysizes[best].size;

    const key_bytes = try a.alloc(KeyByte, size);
    const key = try a.alloc(u8, size);
    const column = try a.alloc(u8, ct.len / size + 1);
    for (key_bytes, key, 0..) |*entry, *k, pos| {
        var len: usize = 0; // every size-th byte starting at pos
        var i = pos;
        while (i < ct.len) : (i += size) {
            column[len] = ct[i];
            len += 1;
        }
        const found = lib.bestSingle(column[0..len]);
        entry.* = .{ .pos = pos, .key = found.key, .score = found.score };
        k.* = found.key;
    }
    const plaintext = try lib.xorRepeat(a, ct, key);

    return .{ .answer = key, .data = try json.from(a, .{
        .hamming_test = lib.hamming("this is a test", "wokka wokka!!!"),
        .ciphertext = try lib.hex(a, ct),
        .keysizes = @as([]const KeySize, &keysizes),
        .keysize = size,
        .key_bytes = key_bytes,
        .key = key,
        .plaintext = plaintext,
    }) };
}
