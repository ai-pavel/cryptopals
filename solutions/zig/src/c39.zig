//! Challenge 39 — Implement RSA.
//!
//! Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
//! decryption are a single modular exponentiation each.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const message = "RSA is just modular exponentiation";

const Row = struct { a: i64, b: i64, q: i64, x: i64 };

/// The rows of extended Euclid, for the visualization.
fn egcdSteps(a: lib.Allocator, a0: i64, b0: i64) ![]const Row {
    var rows: std.ArrayList(Row) = .empty;
    var x: i64, var y: i64 = .{ a0, b0 };
    var x0: i64, var x1: i64 = .{ 1, 0 };
    while (y != 0) {
        const q = @divFloor(x, y);
        try rows.append(a, .{ .a = x, .b = y, .q = q, .x = x0 });
        const r = x - q * y;
        x = y;
        y = r;
        const next = x0 - q * x1;
        x0 = x1;
        x1 = next;
    }
    try rows.append(a, .{ .a = x, .b = 0, .q = 0, .x = x0 });
    return rows.items;
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    // A toy key from a prime table, small enough to follow by hand.
    const p = 71;
    const q = 89;
    const e = 3;
    const n = p * q;
    const et = (p - 1) * (q - 1);
    const d = try bm.small(try bm.invMod(a, e, et));
    const c = try bm.powMod(a, 42, e, n);

    // A real-sized key: two 256-bit primes.
    var rng = lib.Rng.init(39);
    const key = try bm.rsaKeygen(a, &rng, 256);
    const m = try bm.fromBytes(a, message);
    const big_c = try bm.powMod(a, m, key.e, key.n);
    const back = try bm.toBytes(a, try bm.powMod(a, big_c, key.d, key.n));

    return .{ .answer = back, .data = try json.from(a, .{
        .invmod_check = .{ .a = 17, .m = 3120, .result = try bm.small(try bm.invMod(a, 17, 3120)), .expected = 2753 },
        .egcd = try egcdSteps(a, 17, 3120),
        .small = .{
            .p = p,
            .q = q,
            .n = n,
            .et = et,
            .e = e,
            .d = d,
            .m = 42,
            .c = try bm.small(c),
            .back = try bm.small(try bm.powMod(a, c, d, n)),
        },
        .big = .{
            .p = try bm.hexnum(a, key.p),
            .q = try bm.hexnum(a, key.q),
            .n = try bm.hexnum(a, key.n),
            .e = 3,
            .d = try bm.hexnum(a, key.d),
            .m = try bm.hexnum(a, m),
            .c = try bm.hexnum(a, big_c),
        },
        .decrypted = back,
    }) };
}
