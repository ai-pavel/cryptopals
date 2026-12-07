//! Challenge 53 — Kelsey and Schneier's Expandable Messages.
//!
//! A long message passes through many intermediate hash states. Hitting any one of them is far
//! easier than hitting the final hash. The length in the padding would give the trick away, so we
//! first build an "expandable message": a prefix that can be made any length without changing its hash.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const mdhash = @import("mdhash.zig");

const bits = 16;
const init = 0x5EED;
const k = 8;

const Pair = struct { extra: usize, short: u64, long_last: u64, state: u32, tries: u64 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var hash = mdhash.Hash.init(a);
    var rng = lib.Rng.init(53);
    const original = try rng.bytes(a, 16 << k); // 2^k blocks
    const target = try hash.md(original, init, bits);

    // 1. Expandable message: k pairs (one block) vs (2^i dummy blocks + one block), same output state.
    var pairs: [k]Pair = undefined;
    var h: u32 = init;
    const dummy = mdhash.block(0);
    for (&pairs, 0..) |*pair, step| {
        const extra = @as(usize, 1) << @intCast(k - 1 - step);
        const long_start = try hash.absorb(h, try lib.zeros(a, 16 * extra), bits);
        const c = try hash.collide(a, h, long_start, bits);
        pair.* = .{ .extra = extra, .short = c.a, .long_last = c.b, .state = c.output, .tries = c.tries };
        h = c.output;
    }

    // 2. Every intermediate state of the original, by the number of blocks consumed.
    var where = std.AutoHashMap(u32, usize).init(a);
    var s: u32 = init;
    for (0..1 << k) |i| {
        s = try hash.compress(s, original[16 * i ..][0..16], bits);
        if (i + 1 > k) _ = try where.getOrPutValue(s, i + 1); // the prefix needs at least k blocks plus the bridge
    }

    // 3. A bridge block from the expandable message's end into one of those states.
    var t: u64 = 0;
    while (!where.contains(try hash.compress(h, &mdhash.block(t), bits))) t += 1;
    const index = where.get(try hash.compress(h, &mdhash.block(t), bits)).?;

    // 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
    const extra = index - 1 - k;
    var prefix: std.ArrayList(u8) = .empty;
    var chosen: [k]bool = undefined;
    for (pairs, &chosen) |p, *take_long| {
        take_long.* = extra & p.extra != 0;
        if (take_long.*) {
            for (0..p.extra) |_| try prefix.appendSlice(a, &dummy);
            try prefix.appendSlice(a, &mdhash.block(p.long_last));
        } else {
            try prefix.appendSlice(a, &mdhash.block(p.short));
        }
    }
    const forged = try std.mem.concat(a, u8, &.{ prefix.items, &mdhash.block(t), original[16 * index ..] });

    const forged_hash = try hash.md(forged, init, bits);
    return .{ .answer = try std.fmt.allocPrint(a, "{x:0>4}", .{forged_hash}), .data = try json.from(a, .{
        .bits = bits,
        .blocks = 1 << k,
        .pairs = pairs,
        .bridge = .{ .block = t, .tries = t + 1, .index = index },
        .chosen = chosen,
        .prefix_blocks = prefix.items.len / 16,
        .target = target,
        .forged_hash = forged_hash,
        .same_length = forged.len == original.len,
        .differ = !std.mem.eql(u8, forged, original),
        .match = forged_hash == target,
        .calls = hash.calls,
        .brute_force_cost = 1 << bits,
    }) };
}
