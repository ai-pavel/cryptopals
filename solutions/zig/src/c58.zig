//! Challenge 58 — Pollard's Method for Catching Kangaroos.
//!
//! When a discrete logarithm is known to lie in an interval, it can be found in about the square
//! root of the interval's size. Combined with the residues from small-subgroup confinement, this
//! recovers a secret even when the small subgroups reveal only part of it.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const subgroup = @import("subgroup.zig");

const p_dec = "11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369848233294239851519212341844337347119899874391456329785623";
const q_dec = "335062023296420808191071248367701059461";
const g_dec = "622952335333961296978159266084741085889881358738459939978290179936063635566740258555167783009058567397963466103140082647486611657350811560630587013183357";
const y20_dec = "7760073848032689505395005705677365876654629189298052775754597607446617558600394076764814236081991643094239886772481052254010323780165093955236429914607119";
const y40_dec = "9388897478013399550694114614498790691034187453089355259602614074132918843899833277397448144245883225611726912025846772975325932794909655215329941809013733";

const Sample = struct { index: u128, k: u64, tame_steps: u64, wild_steps: u64, range_bits: u7, correct: bool };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const p = try bm.fromDec(a, p_dec);
    const q = try bm.fromDec(a, q_dec);
    const g = try bm.fromDec(a, g_dec);

    // The two sample targets from the statement.
    var samples: [2]Sample = undefined;
    for (&samples, [_]u7{ 20, 40 }, [_][]const u8{ y20_dec, y40_dec }) |*sample, bits, y_dec| {
        const y = try bm.fromDec(a, y_dec);
        const run = try subgroup.kangaroo(a, p, g, y, 0, @as(u128, 1) << bits);
        sample.* = .{
            .index = run.index,
            .k = run.k,
            .tame_steps = run.tame_steps,
            .wild_steps = run.wild_steps,
            .range_bits = bits,
            .correct = bm.eql(try bm.powMod(a, g, try bm.big(a, run.index), p), y),
        };
    }

    // Bob again: the small subgroups give only x mod r this time.
    var rng = lib.Rng.init(58);
    var bob = try subgroup.Bob.init(a, &rng, p, g, q);
    const factors = try subgroup.smallFactors(a, try bm.floorDiv(a, try bm.sub(a, p, 1), q), 1 << 16);
    const found = try subgroup.confine(a, &rng, &bob, p, factors, q);
    const n, const r = .{ found.x, found.m };
    // x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
    const y_shifted = try bm.mod(a, try bm.mul(a, bob.public, try bm.powMod(a, g, try bm.sub(a, q, n), p)), p);
    const range = try bm.floorDiv(a, try bm.sub(a, q, 1), r);
    const run = try subgroup.kangaroo(a, p, try bm.powMod(a, g, r, p), y_shifted, 0, try range.toInt(u128));
    const m = try bm.big(a, run.index);
    const x = try bm.add(a, n, try bm.mul(a, m, r));

    const secret = try bm.hexnum(a, x);
    return .{ .answer = secret, .data = try json.from(a, .{
        .samples = samples,
        .steps = found.steps,
        .known_bits = bm.bitLength(r),
        .q_bits = bm.bitLength(q),
        .residue = try bm.hexnum(a, n),
        .range_bits = bm.bitLength(range),
        .kangaroo = .{ .k = run.k, .tame_steps = run.tame_steps, .wild_steps = run.wild_steps, .m = try bm.hexnum(a, m) },
        .secret = secret,
        .correct = bm.eql(x, bob.secret),
    }) };
}
