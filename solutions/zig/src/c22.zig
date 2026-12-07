//! Challenge 22 — Crack an MT19937 seed.
//!
//! A generator seeded with the current time has only as many possible seeds as there were seconds
//! recently. We replay the clock backwards until the first output matches.
//! The waiting is simulated with a virtual clock, so the run is instant and reproducible.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const start = 1_700_000_000; // virtual "now" at the beginning, Unix seconds

const Routine = struct { output: u32, now: u32, seed: u32 };

/// Waits, seeds with the timestamp, waits again. Returns the first output, the time now and the secret seed.
fn routine(rng: *lib.Rng) Routine {
    const seed = start + rng.randint(40, 1000);
    const now = seed + rng.randint(40, 1000);
    var gen = lib.Mt19937.init(seed);
    return .{ .output = gen.next(), .now = now, .seed = seed };
}

const Candidate = struct { t: u32, out: u32, match: bool };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(22);
    const secret = routine(&rng);

    var recent: [12]Candidate = undefined; // the last candidates before the hit, in a ring
    var tried: usize = 0;
    var t = secret.now;
    const found = while (t > secret.now - 3600) : (t -= 1) {
        var gen = lib.Mt19937.init(t);
        const value = gen.next();
        recent[tried % recent.len] = .{ .t = t, .out = value, .match = value == secret.output };
        tried += 1;
        if (value == secret.output) break t;
    } else return error.SeedNotFound;

    const shown = @min(tried, recent.len);
    const steps = try a.alloc(Candidate, shown);
    for (steps, tried - shown..) |*step, i| step.* = recent[i % recent.len];
    return .{ .answer = try std.fmt.allocPrint(a, "{d}", .{found}), .data = try json.from(a, .{
        .output = secret.output,
        .now = secret.now,
        .tried = tried,
        .steps = steps,
        .seed = found,
        .correct = found == secret.seed,
    }) };
}
