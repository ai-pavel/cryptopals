//! Challenge 37 — Break SRP with a zero key.
//!
//! The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
//! S is 0 no matter what the password is, so the client can compute the proof without knowing it.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const srp = @import("srp.zig");

const password = "correct horse battery staple";

const Case = struct { A: []const u8, server_s: []const u8, proof: []const u8, ok: bool };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(37);
    var server = try srp.Server.init(a, &rng, password);
    const names = [_][]const u8{ "0", "N", "2N" };
    var cases: [names.len]Case = undefined;
    var accepted: usize = 0;
    for (&cases, names, 0..) |*case, name, multiple| {
        const hello = try server.hello(a, try bm.mul(a, server.n, multiple));
        const proof = try srp.proofFor(a, try bm.big(a, 0), hello.salt); // we know S will be 0
        const ok = try server.check(a, proof);
        if (ok) accepted += 1;
        case.* = .{ .A = name, .server_s = try bm.hexnum(a, server.s), .proof = try lib.hex(a, &proof), .ok = ok };
    }
    return .{
        .answer = try std.fmt.allocPrint(a, "{d}/{d}", .{ accepted, cases.len }),
        .data = try json.from(a, .{ .cases = cases }),
    };
}
