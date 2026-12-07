//! Challenge 33 — Implement Diffie-Hellman.
//!
//! Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
//! value to your own secret gives the same number on both sides.
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const hashes = @import("hashes.zig");

const Big = bm.Big;

const Exchange = struct { p: Big, g: Big, a: Big, b: Big, A: Big, B: Big, s_alice: Big, s_bob: Big };

fn exchange(a: lib.Allocator, rng: *lib.Rng, p: Big, g: Big) !Exchange {
    const x = try bm.randBelow(a, rng, p);
    const y = try bm.randBelow(a, rng, p);
    const big_a = try bm.powMod(a, g, x, p);
    const big_b = try bm.powMod(a, g, y, p);
    const s_alice = try bm.powMod(a, big_b, x, p);
    const s_bob = try bm.powMod(a, big_a, y, p);
    return .{ .p = p, .g = g, .a = x, .b = y, .A = big_a, .B = big_b, .s_alice = s_alice, .s_bob = s_bob };
}

/// The same exchange with every number as a JSON number (small) or a hex string (big).
fn toJson(a: lib.Allocator, e: Exchange, as_hex: bool) !json.Value {
    const fields = try a.alloc(json.Value.Field, 8);
    inline for (@typeInfo(Exchange).@"struct".field_names, 0..) |name, i| {
        const n = @field(e, name);
        fields[i] = .{ .key = name, .value = if (as_hex) .{ .str = try bm.hexnum(a, n) } else .{ .int = try bm.small(n) } };
    }
    return .{ .obj = fields };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(33);
    const small = try exchange(a, &rng, try bm.big(a, 37), try bm.big(a, 5));
    const big = try exchange(a, &rng, try bm.fromHex(a, bm.nist_p_hex), try bm.big(a, bm.nist_g));
    // 128 bits of key material from the shared secret.
    const key = try lib.hex(a, (try hashes.sha1(a, try bm.toBytes(a, big.s_alice)))[0..16]);
    return .{ .answer = key, .data = try json.from(a, .{
        .small = try toJson(a, small, false),
        .big = try toJson(a, big, true),
        .match = bm.eql(small.s_alice, small.s_bob) and bm.eql(big.s_alice, big.s_bob),
        .key = key,
    }) };
}
