//! Challenge 24 — Create the MT19937 stream cipher and break it.
//!
//! The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
//! enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const known: [14]u8 = @splat('A');
const start = 1_700_000_000; // virtual clock, as in challenge 22
const window = 3600; // how far back a token's timestamp is searched, in seconds

/// Is this token just MT19937 seeded with a recent timestamp? Returns the seed or -1.
fn timeSeedOf(a: lib.Allocator, token: []const u8, now: u32) !i64 {
    var t = now;
    while (t > now - window) : (t -= 1) {
        if (std.mem.eql(u8, try lib.mtKeystream(a, t, token.len), token)) return t;
    }
    return -1;
}

const Token = struct { token: []const u8, seed: i64, now: u32 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(24);
    const seed = rng.randint(0, 0xFFFF);
    const prefix = try rng.bytes(a, rng.randint(4, 20));
    const ct = try lib.mtCrypt(a, seed, try std.mem.concat(a, u8, &.{ prefix, &known }));

    // Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
    const tail = ct[ct.len - known.len ..];
    const want = try lib.xor(a, tail, &known); // the keystream those bytes must have had
    const found: u32 = for (0..0x10000) |guess| {
        const stream = try lib.mtKeystream(a, @intCast(guess), ct.len);
        if (std.mem.eql(u8, stream[ct.len - known.len ..], want)) break @intCast(guess);
    } else return error.SeedNotFound;
    const plaintext = try lib.mtCrypt(a, found, ct);

    // Part 2: is this password-reset token just MT19937 seeded with a recent timestamp?
    const issued = start + rng.randint(0, 600);
    const now = issued + rng.randint(1, 600);
    const weak_token = try lib.mtKeystream(a, issued, 16);
    const strong_token = try rng.bytes(a, 16); // stands in for a token from a real random source

    return .{ .answer = try std.fmt.allocPrint(a, "{d}", .{found}), .data = try json.from(a, .{
        .ciphertext = try lib.hex(a, ct),
        .prefix_len = prefix.len,
        .known = @as([]const u8, &known),
        .seed = found,
        .seeds_tried = found + 1,
        .correct = found == seed,
        .plaintext = try lib.hex(a, plaintext),
        .tokens = [_]Token{
            .{ .token = try lib.hex(a, weak_token), .seed = try timeSeedOf(a, weak_token, now), .now = now },
            .{ .token = try lib.hex(a, strong_token), .seed = try timeSeedOf(a, strong_token, now), .now = now },
        },
    }) };
}
