//! Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.
//!
//! The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
//! "public key" of small order r, his answer depends only on his secret modulo r, which we can find
//! by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const subgroup = @import("subgroup.zig");

const p_dec = "7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771";
const g_dec = "4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184896212352329118608100083187535033402010599512641674644143";
const q_dec = "236234353446506858198510045061214171961";

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const p = try bm.fromDec(a, p_dec);
    const g = try bm.fromDec(a, g_dec);
    const q = try bm.fromDec(a, q_dec);
    var rng = lib.Rng.init(57);
    var bob = try subgroup.Bob.init(a, &rng, p, g, q);
    const factors = try subgroup.smallFactors(a, try bm.floorDiv(a, try bm.sub(a, p, 1), q), 1 << 16);
    const found = try subgroup.confine(a, &rng, &bob, p, factors, q);
    var mac_checks: u64 = 0;
    for (found.steps) |step| mac_checks += step.tries;
    const secret = try bm.hexnum(a, found.x);
    return .{ .answer = secret, .data = try json.from(a, .{
        .q_bits = bm.bitLength(q),
        .factors = factors,
        .steps = found.steps,
        .modulus_bits = bm.bitLength(found.m),
        .queries = bob.queries,
        .mac_checks = mac_checks,
        .secret = secret,
        .correct = bm.eql(found.x, bob.secret),
    }) };
}
