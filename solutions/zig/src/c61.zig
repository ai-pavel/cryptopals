//! Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).
//!
//! A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
//! anyone can construct a different public key under which someone else's signature verifies:
//! in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const ec = @import("ec.zig");
const hashes = @import("hashes.zig");
const subgroup = @import("subgroup.zig");

const Big = bm.Big;
const message = "I, Alice, wrote this";
const asn1_sha1 = "\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14";
const prime_bits = 260;

/// The odd primes below 2000.
const small_primes = blk: {
    @setEvalBranchQuota(100_000);
    var out: []const u64 = &.{};
    var n: u64 = 3;
    while (n < 2000) : (n += 2) {
        var d: u64 = 3;
        while (d < 45 and (d >= n or n % d != 0)) d += 2;
        if (d >= 45) out = out ++ .{n};
    }
    break :blk out;
};

const Signature = struct { r: Big, s: Big };

fn digest(a: lib.Allocator, curve: ec.Curve) !Big {
    return bm.mod(a, try bm.fromBytes(a, &bm.sha256(message)), curve.n);
}

fn ecdsaSign(a: lib.Allocator, curve: ec.Curve, d: Big, k: Big) !Signature {
    const r = try bm.mod(a, (try curve.mul(a, k, curve.g)).?.x, curve.n);
    const s = try bm.mod(a, try bm.mul(a, try bm.add(a, try digest(a, curve), try bm.mul(a, d, r)), try bm.invMod(a, k, curve.n)), curve.n);
    return .{ .r = r, .s = s };
}

fn ecdsaVerify(a: lib.Allocator, curve: ec.Curve, sig: Signature, public: ?ec.Point, base: ?ec.Point) !bool {
    const n = curve.n;
    const w = try bm.invMod(a, sig.s, n);
    const point = try curve.add(
        a,
        try curve.mul(a, try bm.mod(a, try bm.mul(a, try digest(a, curve), w), n), base),
        try curve.mul(a, try bm.mod(a, try bm.mul(a, sig.r, w), n), public),
    );
    const q = point orelse return false;
    return bm.eql(try bm.mod(a, q.x, n), sig.r);
}

/// PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest.
fn pad(a: lib.Allocator, size: usize) !Big {
    const tail = try std.mem.concat(a, u8, &.{ "\x00", asn1_sha1, &try hashes.sha1(a, message) });
    const block = try a.alloc(u8, size);
    block[0], block[1] = .{ 0, 1 };
    @memset(block[2 .. size - tail.len], 0xFF);
    @memcpy(block[size - tail.len ..], tail);
    return bm.fromBytes(a, block);
}

const Smooth = struct { p: Big, factors: []const u64, tries: u64 };

/// A prime p = 2 * (product of distinct small primes) + 1 for which every number in `roots` is a
/// primitive root.
fn smoothPrime(a: lib.Allocator, rng: *lib.Rng, banned: []const u64, roots: []const Big) !Smooth {
    var tries: u64 = 0;
    while (true) {
        tries += 1;
        var chosen: std.ArrayList(u64) = .empty;
        var product = try bm.big(a, 2);
        while (bm.bitLength(product) < prime_bits) {
            const f = small_primes[rng.randint(0, small_primes.len - 1)];
            if (std.mem.findScalar(u64, chosen.items, f) == null and std.mem.findScalar(u64, banned, f) == null) {
                try chosen.append(a, f);
                product = try bm.mul(a, product, f);
            }
        }
        const p = try bm.add(a, product, 1);
        if (!try bm.isProbablePrime(a, p)) continue;
        const all = try std.mem.concat(a, u64, &.{ &.{2}, chosen.items });
        const primitive = for (roots) |g| {
            for (all) |f| {
                if (bm.eql(try bm.powMod(a, g, try bm.floorDiv(a, product, f), p), 1)) break;
            } else continue;
            break false;
        } else true;
        if (primitive) {
            std.mem.sort(u64, chosen.items, {}, std.sort.asc(u64));
            return .{ .p = p, .factors = chosen.items, .tries = tries };
        }
    }
}

/// Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time.
fn dlogSmooth(a: lib.Allocator, g: Big, y: Big, p: Big, factors: []const u64) !Big {
    const p1 = try bm.sub(a, p, 1);
    const residues = try a.alloc(u64, factors.len);
    for (residues, factors) |*e, f| {
        // both now live in the subgroup of order f
        const gf = try bm.powMod(a, g, try bm.floorDiv(a, p1, f), p);
        const yf = try bm.powMod(a, y, try bm.floorDiv(a, p1, f), p);
        var cur = try bm.big(a, 1);
        e.* = 0;
        while (!bm.eql(cur, yf)) : (e.* += 1) cur = try bm.mod(a, try bm.mul(a, cur, gf), p);
    }
    return (try subgroup.crt(a, residues, factors)).x;
}

fn hexPoint(a: lib.Allocator, point: ?ec.Point) ![2][]const u8 {
    return .{ try bm.hexnum(a, point.?.x), try bm.hexnum(a, point.?.y) };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const curve = try ec.Curve.init(a);
    const n = curve.n;
    const n1 = try bm.sub(a, n, 1);
    var rng = lib.Rng.init(61);

    // --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
    const d = try bm.add(a, 1, try bm.randBelow(a, &rng, n1));
    const q_alice = try curve.mul(a, d, curve.g);
    const sig = try ecdsaSign(a, curve, d, try bm.add(a, 1, try bm.randBelow(a, &rng, n1)));
    const d_eve = try bm.add(a, 1, try bm.randBelow(a, &rng, n1));
    const s_inv = try bm.invMod(a, sig.s, n);
    const w1 = try bm.mod(a, try bm.mul(a, try digest(a, curve), s_inv), n);
    const w2 = try bm.mod(a, try bm.mul(a, sig.r, s_inv), n);
    const big_r = try curve.add(a, try curve.mul(a, w1, curve.g), try curve.mul(a, w2, q_alice)); // the point the verifier reconstructs
    const g_eve = try curve.mul(a, try bm.invMod(a, try bm.mod(a, try bm.add(a, w1, try bm.mul(a, w2, d_eve)), n), n), big_r);
    const q_eve = try curve.mul(a, d_eve, g_eve);
    const ecdsa_eve = try ecdsaVerify(a, curve, sig, q_eve, g_eve);

    // --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
    const key = try bm.rsaKeygen(a, &rng, 256);
    const padded = try pad(a, (bm.bitLength(key.n) + 7) / 8);
    const signature = try bm.powMod(a, padded, key.d, key.n);
    const roots = [_]Big{ signature, padded };
    const p = try smoothPrime(a, &rng, &.{}, &roots);
    const q = try smoothPrime(a, &rng, p.factors, &roots);
    const ep = try dlogSmooth(a, signature, padded, p.p, try std.mem.concat(a, u64, &.{ &.{2}, p.factors }));
    const eq = try dlogSmooth(a, signature, padded, q.p, try std.mem.concat(a, u64, &.{ &.{2}, q.factors }));
    const p1 = try bm.sub(a, p.p, 1);
    const half_q1 = try bm.shr(a, try bm.sub(a, q.p, 1), 1);
    // p-1 and q-1 share only the factor 2
    const e_eve = (try subgroup.crt(a, [_]Big{ ep, try bm.mod(a, eq, half_q1) }, [_]Big{ p1, half_q1 })).x;
    const n_eve = try bm.mul(a, p.p, q.p);
    const rsa_eve = bm.eql(try bm.powMod(a, signature, e_eve, n_eve), padded);
    const d_eve_rsa = try bm.invMod(a, e_eve, try bm.mul(a, p1, try bm.sub(a, q.p, 1)));

    const forged = @as(u8, @intFromBool(ecdsa_eve)) + @intFromBool(rsa_eve);
    return .{ .answer = try std.fmt.allocPrint(a, "{d}/2", .{forged}), .data = try json.from(a, .{
        .message = message,
        .ecdsa = .{
            .r = try bm.hexnum(a, sig.r),
            .s = try bm.hexnum(a, sig.s),
            .alice_key = try hexPoint(a, q_alice),
            .eve_base = try hexPoint(a, g_eve),
            .eve_key = try hexPoint(a, q_eve),
            .alice_verifies = try ecdsaVerify(a, curve, sig, q_alice, curve.g),
            .eve_verifies = ecdsa_eve,
            .eve_base_has_order_n = try curve.mul(a, n, g_eve) == null,
            .keys_differ = !ec.eql(q_eve, q_alice),
        },
        .rsa = .{
            .alice_n = try bm.hexnum(a, key.n),
            .signature = try bm.hexnum(a, signature),
            .alice_verifies = bm.eql(try bm.powMod(a, signature, key.e, key.n), padded),
            .p = try bm.hexnum(a, p.p),
            .q = try bm.hexnum(a, q.p),
            .p_factors = p.factors,
            .q_factors = q.factors,
            .candidates_tried = p.tries + q.tries,
            .eve_e = try bm.hexnum(a, e_eve),
            .eve_n = try bm.hexnum(a, n_eve),
            .eve_n_larger = bm.cmp(n_eve, key.n) == .gt,
            .eve_verifies = rsa_eve,
            .eve_has_private_key = bm.eql(try bm.powMod(a, try bm.powMod(a, padded, e_eve, n_eve), d_eve_rsa, n_eve), padded),
        },
    }) };
}
