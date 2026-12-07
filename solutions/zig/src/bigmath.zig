//! Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA.
//!
//! A thin layer over `std.math.big.int.Managed`. Every operation returns a new number allocated
//! from `a`; operands may be big numbers or plain integers. The heavy loops (modular exponentiation,
//! inverses, prime search, cube roots) keep their temporaries in a private arena and copy out only
//! the result, so the run's arena grows by one number per call.
const std = @import("std");
const lib = @import("lib.zig");

pub const Big = std.math.big.int.Managed;
const Allocator = lib.Allocator;
const Order = std.math.Order;
const limb_bits = @bitSizeOf(std.math.big.Limb);

/// The 1536-bit MODP group from RFC 3526, as given in challenge 33.
pub const nist_p_hex =
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd" ++
    "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed" ++
    "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f" ++
    "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff";
pub const nist_g = 2;
const small_primes = [_]u64{ 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 };

/// A private arena for the temporaries of one heavy computation.
fn scratchArena() std.heap.ArenaAllocator {
    return std.heap.ArenaAllocator.init(std.heap.page_allocator);
}

// ---------------------------------------------------------------- conversions

/// A big number as is, or a plain integer converted to one.
pub fn big(a: Allocator, v: anytype) !Big {
    return if (@TypeOf(v) == Big) v else Big.initSet(a, v);
}

pub fn fromHex(a: Allocator, text: []const u8) !Big {
    var n = try Big.init(a);
    try n.setString(16, text);
    return n;
}

pub fn fromDec(a: Allocator, text: []const u8) !Big {
    var n = try Big.init(a);
    try n.setString(10, text);
    return n;
}

pub fn fromBytes(a: Allocator, data: []const u8) !Big {
    var n = try Big.initCapacity(a, std.math.big.int.calcTwosCompLimbCount(8 * data.len));
    var m = n.toMutable();
    m.readTwosComplement(data, 8 * data.len, .big, .unsigned);
    n.setMetadata(m.positive, m.len);
    return n;
}

/// Minimal big-endian bytes; zero is the empty string.
pub fn toBytes(a: Allocator, n: Big) ![]u8 {
    return toBytesPadded(a, n, 0);
}

/// Big-endian bytes, left-padded with zeros to at least `size` bytes (Python's rjust).
pub fn toBytesPadded(a: Allocator, n: Big, size: usize) ![]u8 {
    const out = try a.alloc(u8, @max(size, (bitLength(n) + 7) / 8));
    n.toConst().writeTwosComplement(out, .big);
    return out;
}

/// Numbers travel through the trace as lowercase hex strings without a prefix.
pub fn hexnum(a: Allocator, n: Big) ![]u8 {
    return n.toString(a, 16, .lower);
}

/// A number small enough for a plain JSON number.
pub fn small(n: Big) !i64 {
    return n.toInt(i64);
}

pub fn bitLength(n: Big) usize {
    return n.bitCountAbs();
}

pub fn bit(n: Big, i: usize) bool {
    const limbs = n.toConst().limbs;
    if (i / limb_bits >= limbs.len) return false;
    return (limbs[i / limb_bits] >> @intCast(i % limb_bits)) & 1 == 1;
}

/// n mod d for a small d, straight from the limbs.
fn modSmall(n: Big, d: u64) u64 {
    var r: u128 = 0;
    const limbs = n.toConst().limbs;
    var i = limbs.len;
    while (i > 0) {
        i -= 1;
        r = ((r << limb_bits) | limbs[i]) % d;
    }
    return @intCast(r);
}

// ---------------------------------------------------------------- arithmetic

pub fn cmp(x: Big, y: anytype) Order {
    return if (@TypeOf(y) == Big) x.order(y) else x.toConst().orderAgainstScalar(y);
}

pub fn eql(x: Big, y: anytype) bool {
    return cmp(x, y) == .eq;
}

pub fn add(a: Allocator, x: anytype, y: anytype) !Big {
    var r = try Big.init(a);
    try r.add(&try big(a, x), &try big(a, y));
    return r;
}

pub fn sub(a: Allocator, x: anytype, y: anytype) !Big {
    var r = try Big.init(a);
    try r.sub(&try big(a, x), &try big(a, y));
    return r;
}

pub fn mul(a: Allocator, x: anytype, y: anytype) !Big {
    var r = try Big.init(a);
    try r.mul(&try big(a, x), &try big(a, y));
    return r;
}

/// Python's x // y: rounds towards minus infinity, also for negative x.
pub fn floorDiv(a: Allocator, x: anytype, y: anytype) !Big {
    var q = try Big.init(a);
    var r = try Big.init(a);
    try q.divFloor(&r, &try big(a, x), &try big(a, y));
    return q;
}

/// Python's x % y: for a positive y the result is always in [0, y).
pub fn mod(a: Allocator, x: anytype, y: anytype) !Big {
    var q = try Big.init(a);
    var r = try Big.init(a);
    try q.divFloor(&r, &try big(a, x), &try big(a, y));
    return r;
}

/// -(-x // y): rounds towards plus infinity.
pub fn ceilDiv(a: Allocator, x: anytype, y: anytype) !Big {
    var neg = try (try big(a, x)).cloneWithDifferentAllocator(a);
    neg.negate();
    var q = try floorDiv(a, neg, y);
    q.negate();
    return q;
}

pub fn shl(a: Allocator, x: anytype, shift: usize) !Big {
    var r = try Big.init(a);
    try r.shiftLeft(&try big(a, x), shift);
    return r;
}

pub fn shr(a: Allocator, x: anytype, shift: usize) !Big {
    var r = try Big.init(a);
    try r.shiftRight(&try big(a, x), shift);
    return r;
}

pub fn bitOr(a: Allocator, x: anytype, y: anytype) !Big {
    var r = try Big.init(a);
    try r.bitOr(&try big(a, x), &try big(a, y));
    return r;
}

/// base^exp mod m by square-and-multiply, from the top bit of the exponent down.
pub fn powMod(a: Allocator, base: anytype, exp: anytype, m: anytype) !Big {
    var scratch = scratchArena();
    defer scratch.deinit();
    const t = scratch.allocator();
    const e = try big(t, exp);
    const n = try big(t, m);
    const b = try mod(t, base, n);
    var result = try Big.initSet(t, 1);
    var product = try Big.init(t);
    var q = try Big.init(t);
    var i = bitLength(e);
    while (i > 0) {
        i -= 1;
        try product.sqr(&result);
        try q.divFloor(&result, &product, &n);
        if (bit(e, i)) {
            try product.mul(&result, &b);
            try q.divFloor(&result, &product, &n);
        }
    }
    return result.cloneWithDifferentAllocator(a);
}

/// The multiplicative inverse of x modulo m by extended Euclid; fails if it does not exist.
pub fn invMod(a: Allocator, x: anytype, m: anytype) !Big {
    var scratch = scratchArena();
    defer scratch.deinit();
    const t = scratch.allocator();
    // Invariant: r0 = x0 * x (mod m) and r1 = x1 * x (mod m); the coefficients go negative.
    var r0 = try mod(t, x, m);
    var r1 = try big(t, m);
    var x0 = try Big.initSet(t, 1);
    var x1 = try Big.initSet(t, 0);
    while (!r1.eqlZero()) {
        const q = try floorDiv(t, r0, r1);
        const r2 = try sub(t, r0, try mul(t, q, r1));
        r0 = r1;
        r1 = r2;
        const x2 = try sub(t, x0, try mul(t, q, x1));
        x0 = x1;
        x1 = x2;
    }
    if (!eql(r0, 1)) return error.NoInverse;
    return (try mod(t, x0, m)).cloneWithDifferentAllocator(a);
}

/// A reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n.
pub fn randBelow(a: Allocator, rng: *lib.Rng, n: Big) !Big {
    return mod(a, try fromBytes(a, try rng.bytes(a, (bitLength(n) + 7) / 8)), n);
}

// ---------------------------------------------------------------- hashes

pub fn sha256(data: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    return out;
}

pub fn hmacSha256(key: []const u8, message: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&out, message, key);
    return out;
}

// ---------------------------------------------------------------- primes and RSA

/// Miller–Rabin with twelve fixed bases, so every language agrees on the answer.
pub fn isProbablePrime(a: Allocator, n: Big) !bool {
    if (cmp(n, 2) == .lt) return false;
    for (small_primes) |p| {
        if (modSmall(n, p) == 0) return eql(n, p);
    }
    const n1 = try sub(a, n, 1);
    var r: usize = 0;
    while (!bit(n1, r)) r += 1; // n - 1 = d * 2^r with d odd
    const d = try shr(a, n1, r);
    for (small_primes) |base| {
        var x = try powMod(a, base, d, n);
        if (eql(x, 1) or eql(x, n1)) continue;
        for (0..r - 1) |_| {
            x = try mod(a, try mul(a, x, x), n);
            if (eql(x, n1)) break;
        } else return false;
    }
    return true;
}

/// A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1.
pub fn genPrime(a: Allocator, rng: *lib.Rng, bits: usize) !Big {
    var scratch = scratchArena();
    defer scratch.deinit();
    const t = scratch.allocator();
    const top = try shl(t, 1, bits - 1);
    var n = try bitOr(t, try bitOr(t, try fromBytes(t, try rng.bytes(t, bits / 8)), top), 1);
    while (modSmall(n, 3) != 2 or !try isProbablePrime(t, n)) n = try add(t, n, 2);
    return n.cloneWithDifferentAllocator(a);
}

pub const Key = struct { p: Big, q: Big, n: Big, e: Big, d: Big };

/// RSA key with e = 3 from two `bits`-bit primes.
pub fn rsaKeygen(a: Allocator, rng: *lib.Rng, bits: usize) !Key {
    const p = try genPrime(a, rng, bits);
    const q = try genPrime(a, rng, bits);
    const et = try mul(a, try sub(a, p, 1), try sub(a, q, 1));
    return .{ .p = p, .q = q, .n = try mul(a, p, q), .e = try big(a, 3), .d = try invMod(a, 3, et) };
}

/// Integer cube root (floor) by binary search.
pub fn icbrt(a: Allocator, n: Big) !Big {
    var scratch = scratchArena();
    defer scratch.deinit();
    const t = scratch.allocator();
    var lo = try big(t, 0);
    var hi = try shl(t, 1, (bitLength(n) + 2) / 3 + 1);
    while (cmp(lo, hi) == .lt) {
        const mid = try shr(t, try add(t, try add(t, lo, hi), 1), 1);
        if (cmp(try mul(t, try mul(t, mid, mid), mid), n) != .gt) lo = mid else hi = try sub(t, mid, 1);
    }
    return lo.cloneWithDifferentAllocator(a);
}

/// c^d mod n computed through the two prime factors (CRT), about four times faster.
pub fn rsaDecrypt(a: Allocator, key: Key, c: Big) !Big {
    const p, const q = .{ key.p, key.q };
    const mp = try powMod(a, try mod(a, c, p), try mod(a, key.d, try sub(a, p, 1)), p);
    const mq = try powMod(a, try mod(a, c, q), try mod(a, key.d, try sub(a, q, 1)), q);
    const h = try mod(a, try mul(a, try sub(a, mp, mq), try invMod(a, q, p)), p);
    return mod(a, try add(a, mq, try mul(a, q, h)), key.n);
}
