//! SHA-1, MD4 and HMAC written from the specifications.
//!
//! Both hash functions can be resumed from a given internal state, which is what a
//! length-extension attack needs.
const std = @import("std");
const Allocator = std.mem.Allocator;
const Endian = std.builtin.Endian;
const rotl = std.math.rotl;

pub const sha1_init = [5]u32{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
pub const md4_init = [4]u32{ 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476 };

/// Merkle–Damgård padding for a message of total_len bytes: 0x80, zeros, 64-bit bit length.
pub fn mdPadding(a: Allocator, total_len: usize, endian: Endian) ![]u8 {
    const zeros = (64 + 55 - total_len % 64) % 64;
    const out = try a.alloc(u8, 1 + zeros + 8);
    out[0] = 0x80;
    @memset(out[1 .. 1 + zeros], 0);
    std.mem.writeInt(u64, out[1 + zeros ..][0..8], total_len * 8, endian);
    return out;
}

/// Pads the data, runs the compression function over every block and serialises the state.
fn digest(
    comptime words: usize,
    comptime endian: Endian,
    comptime compress: fn (*[words]u32, *const [64]u8) void,
    a: Allocator,
    data: []const u8,
    state: [words]u32,
    prior_len: usize,
) ![words * 4]u8 {
    const padded = try std.mem.concat(a, u8, &.{ data, try mdPadding(a, prior_len + data.len, endian) });
    var h = state;
    var i: usize = 0;
    while (i < padded.len) : (i += 64) compress(&h, padded[i..][0..64]);
    var out: [words * 4]u8 = undefined;
    for (h, 0..) |word, j| std.mem.writeInt(u32, out[4 * j ..][0..4], word, endian);
    return out;
}

/// The internal state a digest was serialised from: the registers a, b, c, ...
pub fn registers(comptime words: usize, tag: [words * 4]u8, endian: Endian) [words]u32 {
    var out: [words]u32 = undefined;
    for (&out, 0..) |*word, j| word.* = std.mem.readInt(u32, tag[4 * j ..][0..4], endian);
    return out;
}

fn sha1Compress(state: *[5]u32, block: *const [64]u8) void {
    var w: [80]u32 = undefined;
    for (0..16) |i| w[i] = std.mem.readInt(u32, block[4 * i ..][0..4], .big);
    for (16..80) |i| w[i] = rotl(u32, w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    var a, var b, var c, var d, var e = state.*;
    for (w, 0..) |wi, i| {
        const f, const k: u32 = if (i < 20)
            .{ (b & c) | (~b & d), 0x5A827999 }
        else if (i < 40)
            .{ b ^ c ^ d, 0x6ED9EBA1 }
        else if (i < 60)
            .{ (b & c) | (b & d) | (c & d), 0x8F1BBCDC }
        else
            .{ b ^ c ^ d, 0xCA62C1D6 };
        const t = rotl(u32, a, 5) +% f +% e +% k +% wi;
        e = d;
        d = c;
        c = rotl(u32, b, 30);
        b = a;
        a = t;
    }
    for (state, [_]u32{ a, b, c, d, e }) |*s, x| s.* +%= x;
}

/// SHA-1 that continues a hash which already absorbed prior_len bytes and stopped in `state`.
pub fn sha1Resume(a: Allocator, data: []const u8, state: [5]u32, prior_len: usize) ![20]u8 {
    return digest(5, .big, sha1Compress, a, data, state, prior_len);
}

pub fn sha1(a: Allocator, data: []const u8) ![20]u8 {
    return sha1Resume(a, data, sha1_init, 0);
}

const md4_order = [3][16]u8{
    .{ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    .{ 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 },
    .{ 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 },
};
const md4_shifts = [3][4]u5{ .{ 3, 7, 11, 19 }, .{ 3, 5, 9, 13 }, .{ 3, 9, 11, 15 } };
const md4_add = [3]u32{ 0, 0x5A827999, 0x6ED9EBA1 };

pub fn md4Compress(state: *[4]u32, block: *const [64]u8) void {
    var x: [16]u32 = undefined;
    for (&x, 0..) |*word, i| word.* = std.mem.readInt(u32, block[4 * i ..][0..4], .little);
    var r = state.*;
    for (0..3) |round| {
        for (0..16) |i| {
            // The updated register cycles a, d, c, b; f takes the other three in order after it.
            const t = (4 - i % 4) % 4;
            const b, const c, const d = .{ r[(t + 1) % 4], r[(t + 2) % 4], r[(t + 3) % 4] };
            const f = switch (round) {
                0 => (b & c) | (~b & d),
                1 => (b & c) | (b & d) | (c & d),
                else => b ^ c ^ d,
            };
            r[t] = rotl(u32, r[t] +% f +% x[md4_order[round][i]] +% md4_add[round], md4_shifts[round][i % 4]);
        }
    }
    for (state, r) |*s, v| s.* +%= v;
}

/// MD4 that continues a hash which already absorbed prior_len bytes and stopped in `state`.
pub fn md4Resume(a: Allocator, data: []const u8, state: [4]u32, prior_len: usize) ![16]u8 {
    return digest(4, .little, md4Compress, a, data, state, prior_len);
}

pub fn md4(a: Allocator, data: []const u8) ![16]u8 {
    return md4Resume(a, data, md4_init, 0);
}

pub fn hmacSha1(a: Allocator, key: []const u8, message: []const u8) ![20]u8 {
    var block: [64]u8 = @splat(0);
    if (key.len > 64) @memcpy(block[0..20], &try sha1(a, key)) else @memcpy(block[0..key.len], key);
    var inner_key: [64]u8 = undefined;
    var outer_key: [64]u8 = undefined;
    for (&inner_key, &outer_key, block) |*i, *o, k| {
        i.* = k ^ 0x36;
        o.* = k ^ 0x5C;
    }
    const inner = try sha1(a, try std.mem.concat(a, u8, &.{ &inner_key, message }));
    return sha1(a, try std.mem.concat(a, u8, &.{ &outer_key, &inner }));
}
