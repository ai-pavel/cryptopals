//! Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.
//!
//! The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
//! so the "shared secret" is zero and the attacker can derive the same key.
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const dh = @import("dh.zig");

const message = "Ice ice baby, too cold";

const Step = struct { from: []const u8, to: []const u8, what: []const u8, note: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(34);
    const p = try bm.fromHex(a, bm.nist_p_hex);
    const g = try bm.big(a, bm.nist_g);
    var alice: dh.Party = .{ .rng = &rng };
    var bob: dh.Party = .{ .rng = &rng };
    const zero = try bm.big(a, 0);

    // A -> M -> B: the attacker swaps A for p.
    const big_a = try alice.keygen(a, p, g);
    const big_b = try bob.keygen(a, p, g);
    try bob.finish(a, p);
    // B -> M -> A: the attacker swaps B for p.
    try alice.finish(a, p);

    // Both sides now hold s = 0; the attacker knows that without knowing a or b.
    const packet_a = try dh.seal(a, &rng, alice.s, message);
    const seen_a = try dh.openSealed(a, zero, packet_a);
    const packet_b = try dh.seal(a, &rng, bob.s, try dh.openSealed(a, bob.s, packet_a));
    const seen_b = try dh.openSealed(a, zero, packet_b);

    const log = [_]Step{
        .{ .from = "A", .to = "M", .what = "p, g, A", .note = "real_public" },
        .{ .from = "M", .to = "B", .what = "p, g, p", .note = "replaced" },
        .{ .from = "B", .to = "M", .what = "B", .note = "real_public" },
        .{ .from = "M", .to = "A", .what = "p", .note = "replaced" },
        .{ .from = "A", .to = "B", .what = "AES-CBC(msg) + iv", .note = "relayed" },
        .{ .from = "B", .to = "A", .what = "AES-CBC(msg) + iv", .note = "relayed" },
    };
    return .{ .answer = seen_a, .data = try json.from(a, .{
        .log = log,
        .public_differ = !bm.eql(big_a, big_b),
        .s_alice = try bm.small(alice.s),
        .s_bob = try bm.small(bob.s),
        .packet_a = try lib.hex(a, packet_a),
        .packet_b = try lib.hex(a, packet_b),
        .attacker_reads_a = seen_a,
        .attacker_reads_b = seen_b,
        .echo_received = try dh.openSealed(a, alice.s, packet_b),
    }) };
}
