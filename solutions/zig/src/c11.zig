//! Challenge 11 — An ECB/CBC detection oracle.
//!
//! The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
//! identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const trials = 16;
const probe: [48]u8 = @splat('A'); // long enough to give two identical blocks after any 5-10 byte prefix

/// The ciphertext and, for checking only, what the oracle secretly did.
const Sealed = struct { ct: []const u8, mode: []const u8, prefix_len: usize, suffix_len: usize };

fn oracle(a: lib.Allocator, rng: *lib.Rng, data: []const u8) !Sealed {
    const key = try rng.bytes(a, 16);
    const prefix = try rng.bytes(a, rng.randint(5, 10));
    const suffix = try rng.bytes(a, rng.randint(5, 10));
    const padded = try lib.pkcs7Pad(a, try std.mem.concat(a, u8, &.{ prefix, data, suffix }), 16);
    if (rng.randint(0, 1) == 0) {
        const ct = try lib.ecbEncrypt(a, key, padded);
        return .{ .ct = ct, .mode = "ECB", .prefix_len = prefix.len, .suffix_len = suffix.len };
    }
    const iv = try rng.bytes(a, 16);
    const ct = try lib.cbcEncrypt(a, key, iv, padded);
    return .{ .ct = ct, .mode = "CBC", .prefix_len = prefix.len, .suffix_len = suffix.len };
}

fn detect(a: lib.Allocator, ct: []const u8) ![]const u8 {
    return if (try lib.countRepeats(a, ct) > 0) "ECB" else "CBC";
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(11);
    var steps: [trials]json.Value = undefined;
    var correct: usize = 0;
    for (&steps, 1..) |*step, trial| {
        const sealed = try oracle(a, &rng, &probe);
        const guess = try detect(a, sealed.ct);
        if (std.mem.eql(u8, guess, sealed.mode)) correct += 1;
        step.* = try json.from(a, .{
            .trial = trial,
            .mode = sealed.mode,
            .prefix_len = sealed.prefix_len,
            .suffix_len = sealed.suffix_len,
            .blocks = try lib.hexBlocks(a, sealed.ct),
            .repeats = try lib.countRepeats(a, sealed.ct),
            .guess = guess,
        });
    }
    return .{
        .answer = try std.fmt.allocPrint(a, "{d}/{d}", .{ correct, trials }),
        .data = try json.from(a, .{
            .probe_len = probe.len,
            .steps = @as([]const json.Value, &steps),
            .correct = correct,
        }),
    };
}
