//! Challenge 45 — DSA parameter tampering.
//!
//! If an attacker may choose the generator g, signatures stop meaning anything:
//! g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
//! g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const dsa = @import("dsa.zig");

const messages = [_][]const u8{ "Hello, world", "Goodbye, world" };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const params = try dsa.Params.init(a);
    const p, const q = .{ params.p, params.q };
    var rng = lib.Rng.init(45);
    const x = try bm.add(a, 1, try bm.randBelow(a, &rng, try bm.sub(a, q, 1)));
    const k = try bm.add(a, 1, try bm.randBelow(a, &rng, try bm.sub(a, q, 1)));
    var forged: usize = 0;

    // g = 0: the public key and every r collapse to 0.
    const g0 = try bm.big(a, 0);
    const y0 = try bm.powMod(a, g0, x, p);
    const sig0 = try params.sign(a, x, try dsa.digest(a, messages[0]), k, g0, false);
    var accepts0: [2]bool = undefined;
    var strict0: [2]bool = undefined;
    for (messages, &accepts0, &strict0) |m, *loose, *strict| {
        const h = try dsa.digest(a, m);
        loose.* = try params.verify(a, y0, h, sig0, g0, false);
        strict.* = try params.verify(a, y0, h, sig0, g0, true);
        if (loose.*) forged += 1;
    }

    // g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
    const g1 = try bm.add(a, p, 1);
    const y1 = try bm.powMod(a, g1, x, p);
    const z = try bm.add(a, 1, try bm.randBelow(a, &rng, try bm.sub(a, q, 1)));
    const r1 = try bm.mod(a, try bm.powMod(a, y1, z, p), q);
    const sig1: dsa.Signature = .{ .r = r1, .s = try bm.mod(a, try bm.mul(a, r1, try bm.invMod(a, z, q)), q) };
    var accepts1: [2]bool = undefined;
    for (messages, &accepts1) |m, *ok| {
        ok.* = try params.verify(a, y1, try dsa.digest(a, m), sig1, g1, true);
        if (ok.*) forged += 1;
    }

    return .{ .answer = try std.fmt.allocPrint(a, "{d}/4", .{forged}), .data = try json.from(a, .{
        .messages = messages,
        .g_zero = .{
            .y = try bm.hexnum(a, y0),
            .r = try bm.hexnum(a, sig0.r),
            .s = try bm.hexnum(a, sig0.s),
            .accepts = accepts0,
            .strict_accepts = strict0,
        },
        .g_p_plus_1 = .{
            .y = try bm.hexnum(a, y1),
            .z = try bm.hexnum(a, z),
            .r = try bm.hexnum(a, sig1.r),
            .s = try bm.hexnum(a, sig1.s),
            .accepts = accepts1,
        },
    }) };
}
