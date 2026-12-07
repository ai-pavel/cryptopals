//! Challenge 12 — Byte-at-a-time ECB decryption (Simple).
//!
//! The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
//! byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

pub const secret_base64 =
    "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg" ++
    "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq" ++
    "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg" ++
    "YnkK";

const Oracle = struct {
    key: []const u8,
    secret: []const u8,

    fn init(a: lib.Allocator) !Oracle {
        var rng = lib.Rng.init(12);
        return .{ .key = try rng.bytes(a, 16), .secret = try lib.base64Decode(a, secret_base64) };
    }

    fn call(self: Oracle, a: lib.Allocator, data: []const u8) ![]u8 {
        const plain = try std.mem.concat(a, u8, &.{ data, self.secret });
        return lib.ecbEncrypt(a, self.key, try lib.pkcs7Pad(a, plain, 16));
    }
};

const Probe = struct { n: usize, len: usize };
pub const Step = struct { i: usize, pad: usize, block: usize, tail: []const u8, target: []const u8, byte: u8 };

/// `n` copies of the filler byte.
pub fn filler(a: lib.Allocator, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    @memset(out, 'A');
    return out;
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const oracle = try Oracle.init(a);

    // 1. Block size and secret length: grow the input until the ciphertext gets longer.
    const base = (try oracle.call(a, "")).len;
    var probe: std.ArrayList(Probe) = .empty;
    try probe.append(a, .{ .n = 0, .len = base });
    var n: usize = 0;
    var len = base;
    while (len == base) {
        n += 1;
        len = (try oracle.call(a, try filler(a, n))).len;
        try probe.append(a, .{ .n = n, .len = len });
    }
    const block_size = len - base;
    const secret_len = base - n;

    // 2. Confirm ECB: identical input blocks must give identical output blocks.
    const is_ecb = try lib.countRepeats(a, try oracle.call(a, try filler(a, 3 * block_size))) > 0;

    // 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
    //    followed by the padding that puts the unknown byte at the end of a block.
    const recovered = try a.alloc(u8, secret_len);
    const steps = try a.alloc(Step, secret_len);
    for (recovered, steps, 0..) |*byte, *step, i| {
        const pad = block_size - 1 - i % block_size;
        const known = try std.mem.concat(a, u8, &.{ try filler(a, pad), recovered[0..i] });
        const tail = known[known.len - (block_size - 1) ..]; // the 15 known bytes before the unknown one
        var query: std.ArrayList(u8) = .empty;
        for (0..256) |c| {
            try query.appendSlice(a, tail);
            try query.append(a, @intCast(c));
        }
        try query.appendSlice(a, known[0..pad]);
        const out = try lib.blocks(a, try oracle.call(a, query.items));
        const target = out[256 + i / block_size];
        // Which candidate block equals the target block.
        byte.* = for (out, 0..) |block, c| {
            if (std.mem.eql(u8, block, target)) break @intCast(c);
        } else unreachable;
        step.* = .{
            .i = i,
            .pad = pad,
            .block = i / block_size,
            .tail = try lib.hex(a, tail),
            .target = try lib.hex(a, target),
            .byte = byte.*,
        };
    }

    return .{ .answer = lib.firstLine(recovered), .data = try json.from(a, .{
        .probe = probe.items,
        .block_size = block_size,
        .secret_len = secret_len,
        .is_ecb = is_ecb,
        .steps = steps,
        .recovered = recovered,
    }) };
}
