//! Challenge 40 — Implement an E=3 RSA Broadcast attack.
//!
//! The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
//! The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const Big = bm.Big;
const message = "The same secret sent to three friends";

const Captured = struct { n: Big, c: Big };
const CapturedHex = struct { n: []const u8, c: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(40);
    const m = try bm.fromBytes(a, message);
    var captured: [3]Captured = undefined; // all the attacker sees
    for (&captured) |*item| {
        const key = try bm.rsaKeygen(a, &rng, 256);
        item.* = .{ .n = key.n, .c = try bm.powMod(a, m, 3, key.n) };
    }

    // CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
    const big_n = try bm.mul(a, try bm.mul(a, captured[0].n, captured[1].n), captured[2].n);
    var terms: [3][]const u8 = undefined;
    var shown: [3]CapturedHex = undefined;
    var total = try bm.big(a, 0);
    for (captured, &terms, &shown) |item, *text, *view| {
        const ms = try bm.floorDiv(a, big_n, item.n);
        const term = try bm.mul(a, try bm.mul(a, item.c, ms), try bm.invMod(a, ms, item.n));
        text.* = try bm.hexnum(a, try bm.mod(a, term, big_n));
        view.* = .{ .n = try bm.hexnum(a, item.n), .c = try bm.hexnum(a, item.c) };
        total = try bm.add(a, total, term);
    }
    const cube = try bm.mod(a, total, big_n); // equals m^3 exactly, because m^3 < n0 * n1 * n2
    const root = try bm.icbrt(a, cube);

    const text = try bm.toBytes(a, root);
    return .{ .answer = text, .data = try json.from(a, .{
        .captured = shown,
        .terms = terms,
        .cube = try bm.hexnum(a, cube),
        .root = try bm.hexnum(a, root),
        .exact = bm.eql(try bm.mul(a, try bm.mul(a, root, root), root), cube),
        .message = text,
    }) };
}
