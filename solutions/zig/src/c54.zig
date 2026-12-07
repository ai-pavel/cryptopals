//! Challenge 54 — Kelsey and Kohno's Nostradamus Attack.
//!
//! Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
//! funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
//! final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const mdhash = @import("mdhash.zig");

const bits = 16;
const init = 0x5EED;
const k = 5;
const message_blocks = 4;
const result = "Final score: Boston 5, New York 3. I knew it all along.";

const Node = struct { state: u32, block: u64 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var hash = mdhash.Hash.init(a);
    var rng = lib.Rng.init(54);

    // 1. Before the event: 2^k distinct leaf states, collided pairwise level by level.
    var leaves: std.ArrayList(u32) = .empty;
    while (leaves.items.len < 1 << k) {
        const s = rng.randint(0, (1 << bits) - 1);
        if (std.mem.findScalar(u32, leaves.items, s) == null) try leaves.append(a, s);
    }
    var levels: std.ArrayList([]const Node) = .empty;
    var states: []const u32 = leaves.items;
    while (states.len > 1) {
        const nodes = try a.alloc(Node, states.len);
        const next = try a.alloc(u32, states.len / 2);
        for (next, 0..) |*out, j| {
            const c = try hash.collide(a, states[2 * j], states[2 * j + 1], bits);
            nodes[2 * j] = .{ .state = states[2 * j], .block = c.a };
            nodes[2 * j + 1] = .{ .state = states[2 * j + 1], .block = c.b };
            out.* = c.output;
        }
        try levels.append(a, nodes);
        states = next;
    }
    const root = states[0];
    const total_len = 16 * (message_blocks + 1 + k); // message + glue block + k blocks down the funnel
    const commitment = try hash.finish(root, total_len, bits);
    const build_calls = hash.calls;

    // 2. After the event: write the real result, then find a glue block into any leaf.
    const message = try a.alloc(u8, 16 * message_blocks);
    @memset(message, ' ');
    @memcpy(message[0..result.len], result);
    const h = try hash.absorb(init, message, bits);
    var t: u64 = 0;
    while (std.mem.findScalar(u32, leaves.items, try hash.compress(h, &mdhash.block(t), bits)) == null) t += 1;
    const leaf = std.mem.findScalar(u32, leaves.items, try hash.compress(h, &mdhash.block(t), bits)).?;

    // 3. Follow the funnel from that leaf to the root.
    var forged: std.ArrayList(u8) = .empty;
    try forged.appendSlice(a, message);
    try forged.appendSlice(a, &mdhash.block(t));
    const path = try a.alloc(usize, levels.items.len);
    var pos = leaf;
    for (levels.items, path) |nodes, *p| {
        try forged.appendSlice(a, &mdhash.block(nodes[pos].block));
        p.* = pos;
        pos /= 2;
    }

    const final = try hash.finish(try hash.absorb(init, forged.items, bits), forged.items.len, bits);
    return .{ .answer = try std.fmt.allocPrint(a, "{x:0>4}", .{commitment}), .data = try json.from(a, .{
        .bits = bits,
        .k = k,
        .levels = levels.items,
        .root = root,
        .commitment = commitment,
        .build_calls = build_calls,
        .message = message,
        .glue = .{ .block = t, .tries = t + 1, .leaf = leaf },
        .path = path,
        .forged_blocks = forged.items.len / 16,
        .final = final,
        .match = final == commitment and forged.items.len == total_len,
        .expected_glue_cost = 1 << (bits - k),
    }) };
}
