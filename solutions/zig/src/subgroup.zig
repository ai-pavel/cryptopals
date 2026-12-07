//! Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.
//!
//! Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
const std = @import("std");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const Big = bm.Big;
const big_int = std.math.big.int;
const Limb = std.math.big.Limb;

pub const message = "crazy flamboyant for the rap enjoyment";

/// Primes below `limit` that divide n exactly once (repeated factors are skipped).
pub fn smallFactors(a: lib.Allocator, n_in: Big, limit: u64) ![]const u64 {
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator); // per-divisor temporaries
    defer scratch.deinit();
    var n = try n_in.clone();
    var out: std.ArrayList(u64) = .empty;
    for (2..limit) |d| {
        _ = scratch.reset(.retain_capacity);
        const t = scratch.allocator();
        var count: usize = 0;
        while ((try bm.mod(t, n, d)).eqlZero()) : (count += 1) try n.copy((try bm.floorDiv(t, n, d)).toConst());
        if (count == 1) try out.append(a, d);
    }
    return out.items;
}

pub const Crt = struct { x: Big, m: Big };

/// Combines x = r_i (mod m_i) for pairwise coprime moduli into x mod (product of m_i).
/// The residues and moduli may be plain integers or big numbers.
pub fn crt(a: lib.Allocator, residues: anytype, moduli: anytype) !Crt {
    var x = try bm.big(a, 0);
    var m = try bm.big(a, 1);
    for (residues, moduli) |r, md| {
        // shift x by a multiple of m to fix it mod `md`
        const fix = try bm.mod(a, try bm.mul(a, try bm.sub(a, r, x), try bm.invMod(a, m, md)), md);
        x = try bm.add(a, x, try bm.mul(a, m, fix));
        m = try bm.mul(a, m, md);
    }
    return .{ .x = try bm.mod(a, x, m), .m = m };
}

pub fn mac(a: lib.Allocator, key: Big, msg: []const u8) ![32]u8 {
    return bm.hmacSha256(try bm.toBytes(a, key), msg);
}

/// Completes a key agreement with whatever public key he is given — he never checks its order.
pub const Bob = struct {
    p: Big,
    secret: Big,
    public: Big,
    queries: usize = 0,

    pub fn init(a: lib.Allocator, rng: *lib.Rng, p: Big, g: Big, q: Big) !Bob {
        const secret = try bm.randBelow(a, rng, q);
        return .{ .p = p, .secret = secret, .public = try bm.powMod(a, g, secret, p) };
    }

    pub fn respond(self: *Bob, a: lib.Allocator, h: Big) ![32]u8 {
        self.queries += 1;
        return mac(a, try bm.powMod(a, h, self.secret, self.p), message);
    }
};

pub const Step = struct { r: u64, residue: u64, tries: u64 };
pub const Confined = struct { x: Big, m: Big, steps: []const Step };

/// Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.
/// If the factors run out first, the product is smaller.
pub fn confine(a: lib.Allocator, rng: *lib.Rng, bob: *Bob, p: Big, factors: []const u64, enough: Big) !Confined {
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator); // per-try temporaries
    defer scratch.deinit();
    var residues: std.ArrayList(u64) = .empty;
    var moduli: std.ArrayList(u64) = .empty;
    var steps: std.ArrayList(Step) = .empty;
    var product = try bm.big(a, 1);
    const p1 = try bm.sub(a, p, 1);
    for (factors) |r| {
        if (bm.cmp(product, enough) == .gt) break;
        var h = try bm.big(a, 1);
        while (bm.eql(h, 1)) { // an element of order r
            h = try bm.powMod(a, try bm.add(a, 1, try bm.randBelow(a, rng, p1)), try bm.floorDiv(a, p1, r), p);
        }
        const tag = try bob.respond(a, h);
        var k = try bm.big(a, 1);
        var residue: u64 = 0;
        while (true) : (residue += 1) { // only r values are possible for h^x
            _ = scratch.reset(.retain_capacity);
            const t = scratch.allocator();
            if (std.mem.eql(u8, &try mac(t, k, message), &tag)) break;
            try k.copy((try bm.mod(t, try bm.mul(t, k, h), p)).toConst());
        }
        try residues.append(a, residue);
        try moduli.append(a, r);
        product = try bm.mul(a, product, r);
        try steps.append(a, .{ .r = r, .residue = residue, .tries = residue + 1 });
    }
    const result = try crt(a, residues.items, moduli.items);
    return .{ .x = result.x, .m = result.m, .steps = steps.items };
}

/// x <- x * y mod p without allocating: the buffers are sized once, for numbers below p.
const MulMod = struct {
    p: big_int.Const,
    product: big_int.Mutable,
    quotient: big_int.Mutable,
    buffer: []Limb,

    fn init(a: lib.Allocator, p: Big) !MulMod {
        const n = p.len();
        return .{
            .p = p.toConst(),
            .product = .init(try a.alloc(Limb, 2 * n + 1), 0),
            .quotient = .init(try a.alloc(Limb, 2 * n + 1), 0),
            .buffer = try a.alloc(Limb, big_int.calcDivLimbsBufferLen(2 * n + 1, n)),
        };
    }

    /// A number below p that the loop can update in place.
    fn number(self: MulMod, a: lib.Allocator, value: Big) !big_int.Mutable {
        var m: big_int.Mutable = .init(try a.alloc(Limb, 2 * self.p.limbs.len + 1), 0);
        m.copy(value.toConst());
        return m;
    }

    fn apply(self: *MulMod, x: *big_int.Mutable, y: big_int.Const) void {
        self.product.mulNoAlias(x.toConst(), y, null);
        self.quotient.divFloor(x, self.product.toConst(), self.p, self.buffer);
    }
};

/// x mod k for a small k, folding the limbs from the top: `base` is 2^limb_bits mod k.
fn modSmall(x: big_int.Mutable, k: u64, base: u64) u64 {
    var r: u64 = 0;
    var i = x.len;
    while (i > 0) {
        i -= 1;
        r = (r * base + x.limbs[i] % k) % k;
    }
    return r;
}

pub const Kangaroo = struct { index: u128, k: u64, tame_steps: u64, wild_steps: u64 };

/// Finds the index of y to the base g, known to lie in [lo, hi], in about sqrt(hi - lo) steps.
///
/// A tame kangaroo starts from g^hi and sets a trap where it stops; a wild one starts from y.
/// Both jump by 2^(position mod k), so once their paths meet they stay together.
pub fn kangaroo(a: lib.Allocator, p: Big, g: Big, y: Big, lo: u128, hi: u128) !Kangaroo {
    var k: u64 = 1;
    while (((@as(u128, 1) << @intCast(k)) - 1) / k < std.math.sqrt(hi - lo) / 2) k += 1; // mean jump of about half the square root
    var mm = try MulMod.init(a, p);
    while (true) : (k += 1) { // the wild one jumped past the trap: change the jumps
        const jumps = try a.alloc(Big, k);
        jumps[0] = try bm.mod(a, g, p);
        for (1..k) |i| jumps[i] = try bm.mod(a, try bm.mul(a, jumps[i - 1], jumps[i - 1]), p);
        const base: u64 = @intCast((@as(u128, 1) << @bitSizeOf(Limb)) % k);
        // The tame kangaroo makes four times the mean jump size in steps.
        const n: u64 = @intCast(4 * ((@as(u128, 1) << @intCast(k)) - 1) / k);
        var xt: u128 = 0;
        var yt = try mm.number(a, try bm.powMod(a, g, try bm.big(a, hi), p));
        for (0..n) |_| {
            const j = modSmall(yt, k, base);
            xt += @as(u128, 1) << @intCast(j);
            mm.apply(&yt, jumps[j].toConst());
        }
        var xw: u128 = 0;
        var yw = try mm.number(a, y);
        var wild: u64 = 0;
        while (xw < hi - lo + xt) {
            const j = modSmall(yw, k, base);
            xw += @as(u128, 1) << @intCast(j);
            mm.apply(&yw, jumps[j].toConst());
            wild += 1;
            if (yw.toConst().eql(yt.toConst())) return .{ .index = hi + xt - xw, .k = k, .tame_steps = n, .wild_steps = wild };
        }
    }
}
