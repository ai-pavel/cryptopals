//! Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.
//!
//! A point is a pair (x, y); the point at infinity (the group identity) is `null`.
const std = @import("std");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const Big = bm.Big;

pub const Point = struct { x: Big, y: Big };

pub const Curve = struct {
    p: Big,
    a: Big,
    b: Big,
    g: Point,
    n: Big, // the prime order of g
    order: Big, // points on the whole curve: 8 * n

    pub fn init(a: lib.Allocator) !Curve {
        return .{
            .p = try bm.fromDec(a, "233970423115425145524320034830162017933"),
            .a = try bm.big(a, -95051),
            .b = try bm.big(a, 11279326),
            .g = .{ .x = try bm.big(a, 182), .y = try bm.fromDec(a, "85518893674295321206118380980485522083") },
            .n = try bm.fromDec(a, "29246302889428143187362802287225875743"),
            .order = try bm.fromDec(a, "233970423115425145498902418297807005944"),
        };
    }

    /// Point addition. Note that the curve's b never appears: the formulas work on any curve with this a.
    pub fn add(c: Curve, a: lib.Allocator, p1: ?Point, p2: ?Point) !?Point {
        const q1 = p1 orelse return p2;
        const q2 = p2 orelse return p1;
        const p = c.p;
        if (bm.eql(q1.x, q2.x) and (try bm.mod(a, try bm.add(a, q1.y, q2.y), p)).eqlZero()) return null;
        const m = if (bm.eql(q1.x, q2.x) and bm.eql(q1.y, q2.y)) blk: {
            const top = try bm.add(a, try bm.mul(a, 3, try bm.mul(a, q1.x, q1.x)), c.a);
            break :blk try bm.mod(a, try bm.mul(a, top, try bm.invMod(a, try bm.mod(a, try bm.mul(a, 2, q1.y), p), p)), p);
        } else blk: {
            const inv = try bm.invMod(a, try bm.mod(a, try bm.sub(a, q2.x, q1.x), p), p);
            break :blk try bm.mod(a, try bm.mul(a, try bm.sub(a, q2.y, q1.y), inv), p);
        };
        const x3 = try bm.mod(a, try bm.sub(a, try bm.sub(a, try bm.mul(a, m, m), q1.x), q2.x), p);
        const y3 = try bm.mod(a, try bm.sub(a, try bm.mul(a, m, try bm.sub(a, q1.x, x3)), q1.y), p);
        return .{ .x = x3, .y = y3 };
    }

    /// Scalar multiplication by double-and-add.
    pub fn mul(c: Curve, a: lib.Allocator, k: anytype, point: ?Point) !?Point {
        var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer scratch.deinit();
        const t = scratch.allocator();
        const e = try bm.big(t, k);
        var result: ?Point = null;
        var acc = point;
        for (0..bm.bitLength(e)) |i| {
            if (bm.bit(e, i)) result = try c.add(t, result, acc);
            acc = try c.add(t, acc, acc);
        }
        return clone(a, result);
    }

    pub fn onCurve(c: Curve, a: lib.Allocator, point: ?Point, b: anytype) !bool {
        const q = point orelse return true;
        const rhs = try bm.add(a, try bm.mul(a, try bm.mul(a, q.x, q.x), q.x), try bm.add(a, try bm.mul(a, c.a, q.x), b));
        return (try bm.mod(a, try bm.sub(a, try bm.mul(a, q.y, q.y), rhs), c.p)).eqlZero();
    }

    /// A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a square.
    pub fn randomPoint(c: Curve, a: lib.Allocator, rng: *lib.Rng, b: anytype) !Point {
        while (true) {
            const x = try bm.randBelow(a, rng, c.p);
            const rhs = try bm.add(a, try bm.mul(a, try bm.mul(a, x, x), x), try bm.add(a, try bm.mul(a, c.a, x), b));
            if (try sqrtMod(a, rhs, c.p)) |y| {
                if (!y.eqlZero()) return .{ .x = x, .y = y };
            }
        }
    }
};

/// The same point with its coordinates copied into `a`.
pub fn clone(a: lib.Allocator, point: ?Point) !?Point {
    const q = point orelse return null;
    return .{ .x = try q.x.cloneWithDifferentAllocator(a), .y = try q.y.cloneWithDifferentAllocator(a) };
}

pub fn eql(p1: ?Point, p2: ?Point) bool {
    const q1 = p1 orelse return p2 == null;
    const q2 = p2 orelse return false;
    return bm.eql(q1.x, q2.x) and bm.eql(q1.y, q2.y);
}

/// A square root of n modulo the prime p by Tonelli–Shanks, or null if n is not a square.
pub fn sqrtMod(a: lib.Allocator, n_in: Big, p: Big) !?Big {
    const n = try bm.mod(a, n_in, p);
    if (n.eqlZero()) return n;
    const p1 = try bm.sub(a, p, 1);
    const half = try bm.shr(a, p1, 1);
    if (!bm.eql(try bm.powMod(a, n, half, p), 1)) return null;
    var q = p1;
    var s: usize = 0;
    while (q.isEven()) : (s += 1) q = try bm.shr(a, q, 1);
    var z: u64 = 2;
    while (!bm.eql(try bm.powMod(a, z, half, p), p1)) z += 1; // the smallest non-residue
    var m = s;
    var c = try bm.powMod(a, z, q, p);
    var t = try bm.powMod(a, n, q, p);
    var r = try bm.powMod(a, n, try bm.shr(a, try bm.add(a, q, 1), 1), p);
    while (!bm.eql(t, 1)) {
        var i: usize = 0;
        var t2 = t;
        while (!bm.eql(t2, 1)) : (i += 1) t2 = try bm.mod(a, try bm.mul(a, t2, t2), p);
        const b = try bm.powMod(a, c, try bm.shl(a, 1, m - i - 1), p);
        const b2 = try bm.mod(a, try bm.mul(a, b, b), p);
        m = i;
        c = b2;
        t = try bm.mod(a, try bm.mul(a, t, b2), p);
        r = try bm.mod(a, try bm.mul(a, r, b), p);
    }
    return r;
}
