//! Challenge 55 — MD4 Collisions (Wang's attack).
//!
//! Wang et al. found a pair of message differences that cancel out inside MD4, provided the
//! intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
//! forced by adjusting message words; the rest must hold by chance, so we try many messages.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const hashes = @import("hashes.zig");

const rotl = std.math.rotl;
const rotr = std.math.rotr;

// Where the search starts. The offset was picked in advance so that the run is short; see typical_trials.
const base = 2_792_404;
const typical_trials = 1 << 22;

const shifts = [4]u5{ 3, 7, 11, 19 };

/// Bits (counted from 1, as in the paper) that must be 0, must be 1, and must equal the same bit
/// of the previous step's value.
const Cond = struct { zeros: []const u6 = &.{}, ones: []const u6 = &.{}, equal: []const u6 = &.{} };

// First-round conditions for the sixteen steps a1, d1, c1, b1, a2, ...
const round1 = [16]Cond{
    .{ .equal = &.{7} }, // a1
    .{ .zeros = &.{7}, .equal = &.{ 8, 11 } }, // d1
    .{ .zeros = &.{11}, .ones = &.{ 7, 8 }, .equal = &.{26} }, // c1
    .{ .zeros = &.{ 8, 11, 26 }, .ones = &.{7} }, // b1
    .{ .zeros = &.{26}, .ones = &.{ 8, 11 }, .equal = &.{14} }, // a2
    .{ .zeros = &.{14}, .ones = &.{26}, .equal = &.{ 19, 20, 21, 22 } }, // d2
    .{ .zeros = &.{ 14, 19, 20, 22 }, .ones = &.{21}, .equal = &.{ 13, 15 } }, // c2
    .{ .zeros = &.{ 15, 19, 20, 21, 22 }, .ones = &.{ 13, 14 }, .equal = &.{17} }, // b2
    .{ .zeros = &.{ 17, 19, 20, 21 }, .ones = &.{ 13, 14, 15, 22 }, .equal = &.{ 23, 26 } }, // a3
    .{ .zeros = &.{ 17, 20, 23 }, .ones = &.{ 13, 14, 15, 21, 22, 26 }, .equal = &.{30} }, // d3
    .{ .zeros = &.{ 20, 21, 22, 23, 26 }, .ones = &.{ 17, 30 }, .equal = &.{32} }, // c3
    .{ .zeros = &.{ 20, 30, 32 }, .ones = &.{ 21, 22, 26 }, .equal = &.{23} }, // b3
    .{ .zeros = &.{ 23, 26, 32 }, .ones = &.{30}, .equal = &.{ 27, 29 } }, // a4
    .{ .zeros = &.{ 23, 26, 30 }, .ones = &.{ 27, 29, 32 } }, // d4
    .{ .zeros = &.{ 27, 29, 30 }, .ones = &.{ 23, 26 }, .equal = &.{19} }, // c4
    .{ .zeros = &.{ 19, 30 }, .ones = &.{ 26, 27, 29 } }, // b4
};
// Conditions on a5, the first step of round two: (bit, required value or null for "equal to c4").
const a5_conditions = [_]struct { u6, ?u1 }{ .{ 19, null }, .{ 26, 1 }, .{ 27, 0 }, .{ 29, 1 }, .{ 32, 1 } };

fn mask(bits: []const u6) u32 {
    var out: u32 = 0;
    for (bits) |b| out |= @as(u32, 1) << @intCast(b - 1);
    return out;
}

fn f(x: u32, y: u32, z: u32) u32 {
    return (x & y) | (~x & z);
}

fn g(x: u32, y: u32, z: u32) u32 {
    return (x & y) | (x & z) | (y & z);
}

const Massaged = struct { m: [16]u32, fixed: usize };

/// Adjusts the message so every first-round condition and the a5 conditions hold; also counts how
/// many first-round conditions had to be corrected.
fn massage(words: [16]u32) Massaged {
    var m = words;
    const init = hashes.md4_init;
    var q: [20]u32 = undefined; // a0, d0, c0, b0, a1, d1, ...: the chain in step order
    q[0..4].* = .{ init[0], init[3], init[2], init[1] };
    var fixed: usize = 0;
    for (round1, 0..) |cond, i| {
        const a, const b, const c, const d = .{ q[i], q[i + 3], q[i + 2], q[i + 1] };
        const value = rotl(u32, a +% f(b, c, d) +% m[i], shifts[i % 4]);
        const equal = mask(cond.equal);
        const want = (((value & ~mask(cond.zeros)) | mask(cond.ones)) & ~equal) | (b & equal);
        fixed += @popCount(value ^ want);
        m[i] = rotr(u32, want, shifts[i % 4]) -% a -% f(b, c, d); // the word that produces `want`
        q[i + 4] = want;
    }

    // a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
    // bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
    var a1 = q[4];
    const d1, const c1, const b1, const a2 = .{ q[5], q[6], q[7], q[8] };
    const a4, const d4, const c4, const b4 = .{ q[16], q[17], q[18], q[19] };
    for (a5_conditions) |cond| {
        const shift: u5 = @intCast(cond[0] - 1);
        const a5 = rotl(u32, a4 +% g(b4, c4, d4) +% m[0] +% 0x5A827999, 3);
        const target = cond[1] orelse @as(u1, @truncate(c4 >> shift));
        if (@as(u1, @truncate(a5 >> shift)) != target) {
            a1 ^= @as(u32, 1) << shift;
            m[0] = rotr(u32, a1, 3) -% q[0] -% f(q[3], q[2], q[1]);
            m[1] = rotr(u32, d1, 7) -% q[1] -% f(a1, q[3], q[2]);
            m[2] = rotr(u32, c1, 11) -% q[2] -% f(d1, a1, q[3]);
            m[3] = rotr(u32, b1, 19) -% q[3] -% f(c1, d1, a1);
            m[4] = rotr(u32, a2, 3) -% a1 -% f(b1, c1, d1);
        }
    }
    return .{ .m = m, .fixed = fixed };
}

/// Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16.
fn sister(m: [16]u32) [16]u32 {
    var out = m;
    out[1] +%= 1 << 31;
    out[2] +%= (1 << 31) - (1 << 28);
    out[12] -%= 1 << 16;
    return out;
}

fn pack(words: [16]u32) [64]u8 {
    var out: [64]u8 = undefined;
    for (words, 0..) |w, i| std.mem.writeInt(u32, out[4 * i ..][0..4], w, .little);
    return out;
}

fn compress(words: [16]u32) [4]u32 {
    var state = hashes.md4_init;
    hashes.md4Compress(&state, &pack(words));
    return state;
}

const Hit = struct { m: [16]u32, m2: [16]u32, fixed: usize };

/// Trial number t: a pseudo-random block, massaged; returns the pair if it collides.
fn attempt(t: u32) ?Hit {
    var rng = lib.Rng.init(base + t);
    var words: [16]u32 = undefined;
    for (&words) |*w| w.* = rng.next();
    const massaged = massage(words);
    const m2 = sister(massaged.m);
    if (!std.mem.eql(u32, &compress(massaged.m), &compress(m2))) return null;
    return .{ .m = massaged.m, .m2 = m2, .fixed = massaged.fixed };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var t: u32 = 0;
    const hit = while (true) : (t += 1) {
        if (attempt(t)) |found| break found;
    };
    const block_a = pack(hit.m);
    const block_b = pack(hit.m2);
    const hash_a = try lib.hex(a, &try hashes.md4(a, &block_a));
    const hash_b = try lib.hex(a, &try hashes.md4(a, &block_b));
    var conditions: usize = 0;
    for (round1) |cond| conditions += cond.zeros.len + cond.ones.len + cond.equal.len;
    var differing: std.ArrayList(usize) = .empty;
    for (hit.m, hit.m2, 0..) |x, y, i| {
        if (x != y) try differing.append(a, i);
    }
    return .{ .answer = hash_a, .data = try json.from(a, .{
        .trials = t + 1,
        .typical_trials = typical_trials,
        .conditions_round1 = conditions,
        .conditions_fixed = hit.fixed,
        .message_a = try lib.hex(a, &block_a),
        .message_b = try lib.hex(a, &block_b),
        .words_a = hit.m,
        .words_b = hit.m2,
        .differing_words = differing.items,
        .hash_a = hash_a,
        .hash_b = hash_b,
        .collision = !std.mem.eql(u8, &block_a, &block_b) and std.mem.eql(u8, hash_a, hash_b),
    }) };
}
