//! Challenge 14 — Byte-at-a-time ECB decryption (Harder).
//!
//! Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
//! We first find how many bytes align our input to a block boundary, then attack as before.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const c12 = @import("c12.zig");

const filler = c12.filler;
const block_size = 16;

const Oracle = struct {
    key: []const u8,
    prefix: []const u8,
    secret: []const u8,

    fn init(a: lib.Allocator) !Oracle {
        var rng = lib.Rng.init(14);
        const key = try rng.bytes(a, 16);
        const prefix = try rng.bytes(a, rng.randint(5, 40));
        return .{ .key = key, .prefix = prefix, .secret = try lib.base64Decode(a, c12.secret_base64) };
    }

    fn call(self: Oracle, a: lib.Allocator, data: []const u8) ![]u8 {
        const plain = try std.mem.concat(a, u8, &.{ self.prefix, data, self.secret });
        return lib.ecbEncrypt(a, self.key, try lib.pkcs7Pad(a, plain, 16));
    }
};

/// Index of the first block that equals the next one, or null.
fn firstDouble(a: lib.Allocator, ct: []const u8) !?usize {
    const bs = try lib.blocks(a, ct);
    for (0..bs.len - 1) |j| {
        if (std.mem.eql(u8, bs[j], bs[j + 1])) return j;
    }
    return null;
}

const Probe = struct { n: usize, double: i64 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const oracle = try Oracle.init(a);

    // 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
    //    The extra bytes beyond 32 are exactly what completes the prefix's last block.
    var probe: std.ArrayList(Probe) = .empty;
    var n: usize = 2 * block_size;
    const start = while (n < 3 * block_size) : (n += 1) {
        const double = try firstDouble(a, try oracle.call(a, try filler(a, n)));
        try probe.append(a, .{ .n = n, .double = if (double) |j| @intCast(j) else -1 });
        if (double) |j| break j;
    } else return error.NoAlignment;
    const fill = n - 2 * block_size; // bytes needed to finish the prefix's last block
    const prefix_len = start * block_size - fill;

    // 2. Secret length, as in challenge 12 but behind the aligned prefix.
    const base = (try oracle.call(a, try filler(a, fill))).len;
    var k: usize = 1;
    while ((try oracle.call(a, try filler(a, fill + k))).len == base) k += 1;
    const secret_len = base - start * block_size - k;

    // 3. The challenge 12 attack, with every block index shifted by `start`.
    const recovered = try a.alloc(u8, secret_len);
    const steps = try a.alloc(c12.Step, secret_len);
    for (recovered, steps, 0..) |*byte, *step, i| {
        const pad = block_size - 1 - i % block_size;
        const known = try std.mem.concat(a, u8, &.{ try filler(a, pad), recovered[0..i] });
        const tail = known[known.len - (block_size - 1) ..];
        var query: std.ArrayList(u8) = .empty;
        try query.appendSlice(a, try filler(a, fill));
        for (0..256) |c| {
            try query.appendSlice(a, tail);
            try query.append(a, @intCast(c));
        }
        try query.appendSlice(a, known[0..pad]);
        const out = (try lib.blocks(a, try oracle.call(a, query.items)))[start..];
        const target = out[256 + i / block_size];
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
        .@"align" = fill,
        .start_block = start,
        .prefix_len = prefix_len,
        .prefix_len_correct = prefix_len == oracle.prefix.len, // checked only after the attack
        .secret_len = secret_len,
        .steps = steps,
        .recovered = recovered,
    }) };
}
