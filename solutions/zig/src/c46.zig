//! Challenge 46 — RSA parity oracle.
//!
//! The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
//! ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const secret_b64 = "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==";
const keep_every = 8; // the trace keeps every 8th of the 1024 steps

const Step = struct { i: usize, even: bool, upper: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const secret = try lib.base64Decode(a, secret_b64);
    var rng = lib.Rng.init(46);
    const key = try bm.rsaKeygen(a, &rng, 512);
    const n = key.n;

    var c = try bm.powMod(a, try bm.fromBytes(a, secret), key.e, n);
    const double = try bm.powMod(a, 2, key.e, n);

    // The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
    var lo = try bm.big(a, 0);
    var hi = try bm.big(a, 1);
    const bits = bm.bitLength(n);
    var steps: std.ArrayList(Step) = .empty;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator); // per-step temporaries
    defer scratch.deinit();
    for (1..bits + 1) |i| {
        _ = scratch.reset(.retain_capacity);
        const t = scratch.allocator();
        try c.copy((try bm.mod(t, try bm.mul(t, c, double), n)).toConst());
        const even = (try bm.rsaDecrypt(t, key, c)).isEven(); // the oracle
        try lo.shiftLeft(&lo, 1);
        try hi.shiftLeft(&hi, 1);
        if (even) {
            try hi.copy((try bm.sub(t, hi, 1)).toConst()); // no wrap: the plaintext is in the lower half
        } else {
            try lo.copy((try bm.add(t, lo, 1)).toConst()); // wrapped past n: the upper half
        }
        if (i % keep_every == 0 or i == bits) {
            const upper = try bm.shr(a, try bm.mul(a, n, hi), i);
            try steps.append(a, .{ .i = i, .even = even, .upper = try lib.hex(a, try bm.toBytes(a, upper)) });
        }
    }

    const recovered = try bm.toBytes(a, try bm.shr(a, try bm.mul(a, n, hi), bits));
    return .{ .answer = recovered, .data = try json.from(a, .{
        .bits = bits,
        .queries = bits,
        .keep_every = keep_every,
        .steps = steps.items,
        .recovered = recovered,
        .correct = std.mem.eql(u8, recovered, secret),
    }) };
}
