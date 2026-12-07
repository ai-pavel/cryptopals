//! Challenge 52 — Iterated Hash Function Multicollisions.
//!
//! In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
//! each position can use either block of its pair. That makes concatenating two hashes far weaker
//! than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const mdhash = @import("mdhash.zig");

const f_bits = 16;
const g_bits = 20;
const f_init = 0x5EED;
const g_init = 0xC0FFE;

const Step = struct { n: usize, state: u32, a: u64, b: u64, next: u32, tries: u64 };

/// Message number `index`: bit k (from the top) picks block a or b of pair k.
fn message(a: lib.Allocator, pairs: []const [2]u64, index: usize) ![]u8 {
    const out = try a.alloc(u8, 16 * pairs.len);
    for (pairs, 0..) |pair, k| {
        out[16 * k ..][0..16].* = mdhash.block(pair[(index >> @intCast(pairs.len - 1 - k)) & 1]);
    }
    return out;
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var hash = mdhash.Hash.init(a);
    var pairs: std.ArrayList([2]u64) = .empty;
    var steps: std.ArrayList(Step) = .empty;
    var h: u32 = f_init;
    var g_states: []u32 = try a.dupe(u32, &.{g_init}); // g's state after every combination of the pairs so far
    var f_calls: u64 = 0;
    var g_calls: u64 = 0;
    var pick_a: usize = 0;
    var pick_b: usize = 0;
    var g_hash: u32 = 0;

    search: while (true) {
        // One more collision in the cheap hash f doubles the pool of colliding messages.
        var before = hash.calls;
        const c = try hash.collide(a, h, h, f_bits);
        f_calls += hash.calls - before;
        try pairs.append(a, .{ c.a, c.b });
        try steps.append(a, .{ .n = pairs.items.len, .state = h, .a = c.a, .b = c.b, .next = c.output, .tries = c.tries });
        h = c.output;

        // Extend every message in the pool by either block and hash it with g.
        before = hash.calls;
        const extended = try a.alloc(u32, 2 * g_states.len);
        for (g_states, 0..) |s, i| {
            extended[2 * i] = try hash.compress(s, &mdhash.block(c.a), g_bits);
            extended[2 * i + 1] = try hash.compress(s, &mdhash.block(c.b), g_bits);
        }
        g_states = extended;
        g_calls += hash.calls - before;

        if (pairs.items.len >= g_bits / 2) { // the pool is big enough for a birthday collision in g
            var first = std.AutoHashMap(u32, usize).init(a);
            for (g_states, 0..) |s, index| {
                if (first.get(s)) |earlier| {
                    pick_a, pick_b, g_hash = .{ earlier, index, s };
                    break :search;
                }
                try first.put(s, index);
            }
        }
    }

    const n = pairs.items.len;
    const message_a = try message(a, pairs.items, pick_a);
    const message_b = try message(a, pairs.items, pick_b);
    return .{ .answer = try std.fmt.allocPrint(a, "{x:0>4}{x:0>5}", .{ h, g_hash }), .data = try json.from(a, .{
        .f_bits = f_bits,
        .g_bits = g_bits,
        .steps = steps.items,
        .pool = @as(u64, 1) << @intCast(n),
        .f_calls = f_calls,
        .g_calls = g_calls,
        .naive_cost = 1 << ((f_bits + g_bits) / 2),
        .pick_a = pick_a,
        .pick_b = pick_b,
        .message_a = try lib.hex(a, message_a),
        .message_b = try lib.hex(a, message_b),
        .f_hash = h,
        .g_hash = g_hash,
        .differ = !std.mem.eql(u8, message_a, message_b),
    }) };
}
