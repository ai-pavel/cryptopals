//! Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.
//!
//! The point addition formulas never use the curve's b. If Alice does not check that the point she
//! receives is on her curve, we can send points from other curves (same a, different b) that have
//! small-order subgroups, learn her secret modulo each small order, and combine the residues.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const ec = @import("ec.zig");
const subgroup = @import("subgroup.zig");

const message = "crazy flamboyant for the rap enjoyment";
// Curves that differ from ours only in b, with the number of points on each (given in the statement).
const weak_curves = [_]struct { u64, []const u8 }{
    .{ 210, "233970423115425145550826547352470124412" },
    .{ 504, "233970423115425145544350131142039591210" },
    .{ 727, "233970423115425145545378039958152057148" },
};

fn mac(a: lib.Allocator, point: ?ec.Point) ![32]u8 {
    const key = if (point) |q|
        try std.fmt.allocPrint(a, "{s},{s}", .{ try q.x.toString(a, 10, .lower), try q.y.toString(a, 10, .lower) })
    else
        "O";
    return bm.hmacSha256(key, message);
}

const Step = struct { b: u64, r: u64, x: []const u8, on_real_curve: bool, on_weak_curve: bool, residue: u64 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const curve = try ec.Curve.init(a);
    const n1 = try bm.sub(a, curve.n, 1);
    var rng = lib.Rng.init(59);

    // A normal handshake works: both sides derive the same point.
    const a_secret = try bm.add(a, 1, try bm.randBelow(a, &rng, n1));
    const b_secret = try bm.add(a, 1, try bm.randBelow(a, &rng, n1));
    const handshake_ok = ec.eql(
        try curve.mul(a, a_secret, try curve.mul(a, b_secret, curve.g)),
        try curve.mul(a, b_secret, try curve.mul(a, a_secret, curve.g)),
    );

    // Alice answers any point with a MAC keyed by secret * point; she never validates the point.
    const secret = try bm.add(a, 1, try bm.randBelow(a, &rng, n1));
    var queries: usize = 0;

    var residues: std.ArrayList(u64) = .empty;
    var moduli: std.ArrayList(u64) = .empty;
    var steps: std.ArrayList(Step) = .empty;
    var product = try bm.big(a, 1);
    var arenas = [2]std.heap.ArenaAllocator{ .init(std.heap.page_allocator), .init(std.heap.page_allocator) };
    defer for (&arenas) |*arena| arena.deinit();
    for (weak_curves) |weak| {
        const b, const order = .{ weak[0], try bm.fromDec(a, weak[1]) };
        for (try subgroup.smallFactors(a, order, 1 << 16)) |r| {
            if (r == 2 or std.mem.findScalar(u64, moduli.items, r) != null or bm.cmp(product, curve.n) == .gt) continue;
            var h: ?ec.Point = null;
            while (h == null) { // a point of order r on the weak curve
                h = try curve.mul(a, try bm.floorDiv(a, order, r), try curve.randomPoint(a, &rng, b));
            }
            queries += 1;
            const tag = try mac(a, try curve.mul(a, secret, h));
            // k runs through 0*h, 1*h, 2*h, ...; it lives in one arena while the next step uses the other.
            var k: ?ec.Point = null;
            var residue: u64 = 0;
            while (true) : (residue += 1) {
                const arena = &arenas[residue % 2];
                _ = arena.reset(.retain_capacity);
                const t = arena.allocator();
                if (std.mem.eql(u8, &try mac(t, k), &tag)) break;
                k = try curve.add(t, k, h);
            }
            try residues.append(a, residue);
            try moduli.append(a, r);
            product = try bm.mul(a, product, r);
            try steps.append(a, .{
                .b = b,
                .r = r,
                .x = try bm.hexnum(a, h.?.x),
                .on_real_curve = try curve.onCurve(a, h, curve.b),
                .on_weak_curve = try curve.onCurve(a, h, b),
                .residue = residue,
            });
        }
    }

    const found = try subgroup.crt(a, residues.items, moduli.items);
    const hex_secret = try bm.hexnum(a, found.x);
    return .{ .answer = hex_secret, .data = try json.from(a, .{
        .base_order_is_n = try curve.mul(a, curve.n, curve.g) == null,
        .handshake_ok = handshake_ok,
        .real_b = try bm.small(curve.b),
        .steps = steps.items,
        .queries = queries,
        .modulus_bits = bm.bitLength(found.m),
        .n_bits = bm.bitLength(curve.n),
        .secret = hex_secret,
        .correct = bm.eql(found.x, secret),
    }) };
}
