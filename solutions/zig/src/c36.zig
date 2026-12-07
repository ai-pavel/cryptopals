//! Challenge 36 — Implement Secure Remote Password (SRP).
//!
//! The server proves nothing about the password it does not already store, and an eavesdropper sees
//! only values that do not allow an offline guess. Both sides must arrive at the same secret S.
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const srp = @import("srp.zig");

const email = "alice@example.com";
const password = "correct horse battery staple";

const Login = struct { A: []const u8, B: []const u8, salt: []const u8, proof: []const u8, client_s: []const u8, server_s: []const u8, ok: bool };

fn login(a: lib.Allocator, rng: *lib.Rng, server: *srp.Server, pass: []const u8) !Login {
    const secret = try bm.randBelow(a, rng, server.n);
    const big_a = try bm.powMod(a, srp.g, secret, server.n);
    const hello = try server.hello(a, big_a);
    const client = try srp.clientProof(a, server.n, hello.salt, pass, secret, big_a, hello.big_b);
    const ok = try server.check(a, client.proof);
    return .{
        .A = try bm.hexnum(a, big_a),
        .B = try bm.hexnum(a, hello.big_b),
        .salt = try lib.hex(a, hello.salt),
        .proof = try lib.hex(a, &client.proof),
        .client_s = try bm.hexnum(a, client.s),
        .server_s = try bm.hexnum(a, server.s),
        .ok = ok,
    };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(36);
    var server = try srp.Server.init(a, &rng, password);
    const good = try login(a, &rng, &server, password);
    const bad = try login(a, &rng, &server, "wrong password");
    return .{ .answer = if (good.ok and !bad.ok) "OK" else "FAIL", .data = try json.from(a, .{
        .email = email,
        .verifier = try bm.hexnum(a, server.v),
        .good = good,
        .bad = bad,
    }) };
}
