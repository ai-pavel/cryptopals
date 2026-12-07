//! Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.
//!
//! If the attacker controls g, the shared secret collapses to a value the attacker can name:
//! g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const dh = @import("dh.zig");

const Big = bm.Big;
const message = "Ice ice baby, too cold";

const Case = struct { g: []const u8, A: []const u8, B: []const u8, s_guess: []const u8, s_correct: bool, attacker_reads: []const u8 };

fn run(a: lib.Allocator, rng: *lib.Rng, p: Big, name: []const u8, g: Big) !Case {
    var alice: dh.Party = .{ .rng = rng };
    var bob: dh.Party = .{ .rng = rng };
    // The attacker rewrites g during the negotiation, so both sides accept the bad group.
    const big_a = try alice.keygen(a, p, g);
    const big_b = try bob.keygen(a, p, g);
    try alice.finish(a, big_b);
    try bob.finish(a, big_a);
    const packet = try dh.seal(a, rng, alice.s, message);

    // What the attacker deduces from g and the public values alone.
    const p1 = try bm.sub(a, p, 1);
    const guess = if (std.mem.eql(u8, name, "1"))
        try bm.big(a, 1)
    else if (std.mem.eql(u8, name, "p"))
        try bm.big(a, 0)
    else if (bm.eql(big_a, p1) and bm.eql(big_b, p1)) // g = p - 1: s = p - 1 only if both exponents are odd
        p1
    else
        try bm.big(a, 1);

    return .{
        .g = name,
        .A = try bm.hexnum(a, big_a),
        .B = try bm.hexnum(a, big_b),
        .s_guess = try bm.hexnum(a, guess),
        .s_correct = bm.eql(guess, alice.s) and bm.eql(alice.s, bob.s),
        .attacker_reads = try dh.openSealed(a, guess, packet),
    };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(35);
    const p = try bm.fromHex(a, bm.nist_p_hex);
    const cases = [_]Case{
        try run(a, &rng, p, "1", try bm.big(a, 1)),
        try run(a, &rng, p, "p", p),
        try run(a, &rng, p, "p-1", try bm.sub(a, p, 1)),
    };
    var broken: usize = 0;
    for (cases) |c| {
        if (c.s_correct and std.mem.eql(u8, c.attacker_reads, message)) broken += 1;
    }
    return .{
        .answer = try std.fmt.allocPrint(a, "{d}/{d}", .{ broken, cases.len }),
        .data = try json.from(a, .{ .message = message, .cases = cases }),
    };
}
