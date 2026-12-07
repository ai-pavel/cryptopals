//! Challenge 23 — Clone an MT19937 RNG from its output.
//!
//! Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
//! and from then on our copy produces the same numbers as the original.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const n = lib.Mt19937.n;
const predict = 1000;

const Step = struct { index: usize, out: u32, stages: [4]u32 };
const Sample = struct { real: u32, predicted: u32 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(23);
    var victim = lib.Mt19937.init(rng.next());
    var outputs: [n]u32 = undefined;
    for (&outputs) |*y| y.* = victim.next();

    var state: [n]u32 = undefined;
    for (&state, outputs) |*word, y| word.* = lib.untemper(y);
    var clone = lib.Mt19937.fromState(state);
    var hits: usize = 0;
    var sample: [8]Sample = undefined;
    for (0..predict) |i| {
        const real = victim.next();
        const ours = clone.next();
        hits += @intFromBool(real == ours);
        if (i < sample.len) sample[i] = .{ .real = real, .predicted = ours };
    }

    var steps: [8]Step = undefined;
    for (&steps, outputs[0..steps.len], 0..) |*step, y, i| {
        step.* = .{ .index = i, .out = y, .stages = lib.untemperStages(y) };
    }
    return .{ .answer = try std.fmt.allocPrint(a, "{d}/{d}", .{ hits, predict }), .data = try json.from(a, .{
        .observed = n,
        .steps = @as([]const Step, &steps),
        .sample = @as([]const Sample, &sample),
        .hits = hits,
        .predict = predict,
    }) };
}
