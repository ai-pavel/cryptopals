//! Challenge 21 — Implement the MT19937 Mersenne Twister RNG.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const seed = 5489; // the reference implementation's default seed
const known_first = 3499211612; // its well-known first output

const Step = struct { index: usize, raw: u32, stages: [4]u32 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var gen = lib.Mt19937.init(seed);
    var steps: [10]Step = undefined;
    for (&steps, 0..) |*step, i| {
        const raw = gen.raw();
        step.* = .{ .index = i, .raw = raw, .stages = lib.temperStages(raw) };
    }
    const first = steps[0].stages[3];
    const seeded = lib.Mt19937.init(seed); // state right after seeding, before the first twist
    return .{ .answer = try std.fmt.allocPrint(a, "{d}", .{first}), .data = try json.from(a, .{
        .seed = seed,
        .state_head = seeded.state[0..6],
        .steps = @as([]const Step, &steps),
        .known_first = known_first,
        .matches = first == known_first,
    }) };
}
