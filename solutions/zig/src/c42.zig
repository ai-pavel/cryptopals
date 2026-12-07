//! Challenge 42 — Bleichenbacher's e=3 RSA Attack.
//!
//! A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
//! that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
//! take an ordinary cube root: no private key is involved.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const hashes = @import("hashes.zig");

const Big = bm.Big;
const message = "hi mom";
const asn1_sha1 = "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14";
const size = 128; // bytes in a 1024-bit modulus

fn cubedBlock(a: lib.Allocator, n: Big, signature: Big) ![]u8 {
    return bm.toBytesPadded(a, try bm.powMod(a, signature, 3, n), size);
}

fn sloppyVerify(a: lib.Allocator, n: Big, msg: []const u8, signature: Big) !bool {
    const block = try cubedBlock(a, n, signature);
    if (!std.mem.eql(u8, block[0..2], "\x00\x01")) return false;
    var i: usize = 2;
    while (i < size and block[i] == 0xFF) i += 1;
    if (i == 2 or i == size or block[i] != 0) return false;
    const rest = block[i + 1 ..];
    const expected = try std.mem.concat(a, u8, &.{ asn1_sha1, &try hashes.sha1(a, msg) });
    return std.mem.eql(u8, rest[0..@min(rest.len, expected.len)], expected); // the bug: ignores what follows
}

/// 00 01 FF ... FF 00 ASN.1 HASH, filling the whole block.
fn properBlock(a: lib.Allocator, msg: []const u8) ![]u8 {
    const tail = try std.mem.concat(a, u8, &.{ "\x00", asn1_sha1, &try hashes.sha1(a, msg) });
    const block = try a.alloc(u8, size);
    block[0] = 0;
    block[1] = 1;
    @memset(block[2 .. size - tail.len], 0xFF);
    @memcpy(block[size - tail.len ..], tail);
    return block;
}

fn strictVerify(a: lib.Allocator, n: Big, msg: []const u8, signature: Big) !bool {
    return std.mem.eql(u8, try cubedBlock(a, n, signature), try properBlock(a, msg));
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(42);
    const key = try bm.rsaKeygen(a, &rng, 512);
    const n = key.n;
    const digest = try hashes.sha1(a, message);

    const prefix = try std.mem.concat(a, u8, &.{ "\x00\x01\xff\x00", asn1_sha1, &digest });
    const target = try bm.fromBytes(a, try std.mem.concat(a, u8, &.{ prefix, try lib.zeros(a, size - prefix.len) }));
    const forged = try bm.add(a, try bm.icbrt(a, target), 1); // the next integer up: its cube keeps the prefix intact
    const cube = try bm.mul(a, try bm.mul(a, forged, forged), forged);

    const real = try bm.powMod(a, try bm.fromBytes(a, try properBlock(a, message)), key.d, n);
    const accepted = try sloppyVerify(a, n, message, forged);
    return .{ .answer = if (accepted) "true" else "false", .data = try json.from(a, .{
        .message = message,
        .digest = try lib.hex(a, &digest),
        .prefix = try lib.hex(a, prefix),
        .forged = try bm.hexnum(a, forged),
        .cubed = try lib.hex(a, try bm.toBytesPadded(a, cube, size)),
        .garbage_len = size - prefix.len,
        .wraps_modulus = bm.cmp(cube, n) != .lt,
        .sloppy_accepts_forged = accepted,
        .strict_accepts_forged = try strictVerify(a, n, message, forged),
        .strict_accepts_real = try strictVerify(a, n, message, real),
    }) };
}
