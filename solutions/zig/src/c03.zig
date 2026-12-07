//! Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text.
const json = @import("json.zig");
const lib = @import("lib.zig");

const input = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736";

const Candidate = struct { key: usize, score: i64, text_hex: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const ct = try lib.unhex(a, input);
    var candidates: [256]Candidate = undefined;
    var best: u8 = 0;
    for (&candidates, 0..) |*candidate, key| {
        const text = try lib.xorSingle(a, ct, @intCast(key));
        candidate.* = .{ .key = key, .score = lib.score(text), .text_hex = try lib.hex(a, text) };
        if (candidate.score > candidates[best].score) best = @intCast(key);
    }
    const plaintext = try lib.xorSingle(a, ct, best);
    return .{ .answer = plaintext, .data = try json.from(a, .{
        .ciphertext = input,
        .candidates = @as([]const Candidate, &candidates),
        .best_key = best,
        .plaintext = plaintext,
    }) };
}
