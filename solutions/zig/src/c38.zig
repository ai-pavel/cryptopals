//! Challenge 38 — Offline dictionary attack on simplified SRP.
//!
//! Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
//! b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const srp = @import("srp.zig");

const g = bm.nist_g;

const Step = struct { word: []const u8, match: bool };

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(38);
    const n = try srp.modulus(a);
    const words = try lib.readLines(a, io, "data/38.txt");
    const password = words[rng.randint(0, @intCast(words.len - 1))]; // the victim's secret

    // The client talks to what it believes is the server.
    const secret = try bm.randBelow(a, &rng, n);
    const big_a = try bm.powMod(a, g, secret, n);
    // The attacker answers with values of its own choosing.
    const salt = try rng.bytes(a, 16);
    const b = try bm.randBelow(a, &rng, n);
    const big_b = try bm.powMod(a, g, b, n);
    const u = try bm.fromBytes(a, try rng.bytes(a, 16));
    // The client computes its proof from the password.
    const x = try srp.hashInt(a, &.{ salt, password });
    const s_client = try bm.powMod(a, big_b, try bm.add(a, secret, try bm.mul(a, u, x)), n);
    const proof = try srp.proofFor(a, s_client, salt);

    // Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
    var steps: std.ArrayList(Step) = .empty;
    var found: []const u8 = "";
    for (words) |word| {
        const x_guess = try srp.hashInt(a, &.{ salt, word });
        const s = try bm.powMod(a, try bm.mul(a, big_a, try bm.powMod(a, g, try bm.mul(a, x_guess, u), n)), b, n);
        const hit = std.mem.eql(u8, &try srp.proofFor(a, s, salt), &proof);
        try steps.append(a, .{ .word = word, .match = hit });
        if (hit) {
            found = word;
            break;
        }
    }

    return .{ .answer = found, .data = try json.from(a, .{
        .dictionary_size = words.len,
        .A = try bm.hexnum(a, big_a),
        .B = try bm.hexnum(a, big_b),
        .u = try bm.hexnum(a, u),
        .salt = try lib.hex(a, salt),
        .proof = try lib.hex(a, &proof),
        .steps = steps.items,
        .password = found,
        .correct = std.mem.eql(u8, found, password),
    }) };
}
