//! Challenge 44 — DSA nonce recovery from repeated nonce.
//!
//! r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
//! two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const dsa = @import("dsa.zig");

const Big = bm.Big;
const y_hex =
    "2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519" ++
    "b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d" ++
    "83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821";
const expected_fingerprint = "ca8f6f7c66fa362d40760d135b763eb8527d3d52";

const Signed = struct { msg: []const u8, s: Big, r: Big, m: Big };
const Shown = struct { msg: []const u8, r: []const u8, s: []const u8, m: []const u8 };

/// Records of four "name: value" lines: msg, s and r in decimal, m in hex. The messages keep
/// their trailing spaces.
fn readSignatures(a: lib.Allocator, io: lib.Io) ![]const Signed {
    var items: std.ArrayList(Signed) = .empty;
    var values: [4][]const u8 = undefined;
    var field: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, try lib.readFile(a, io, "data/44.txt"), '\n');
    while (lines.next()) |line| {
        const sep = std.mem.find(u8, line, ": ") orelse return error.BadRecord;
        values[field] = line[sep + 2 ..];
        field += 1;
        if (field == 4) {
            try items.append(a, .{
                .msg = values[0],
                .s = try bm.fromDec(a, values[1]),
                .r = try bm.fromDec(a, values[2]),
                .m = try bm.fromHex(a, values[3]),
            });
            field = 0;
        }
    }
    return items.items;
}

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    const params = try dsa.Params.init(a);
    const q = params.q;
    const sigs = try readSignatures(a, io);

    // Group signatures by r; any signature whose r appeared before shares that nonce.
    var pairs: std.ArrayList([2]usize) = .empty;
    for (sigs, 0..) |sig, i| {
        for (sigs[0..i], 0..) |earlier, j| {
            if (bm.eql(earlier.r, sig.r)) {
                try pairs.append(a, .{ j, i });
                break;
            }
        }
    }

    const i, const j = pairs.items[0];
    const first, const second = .{ sigs[i], sigs[j] };
    const ds = try bm.mod(a, try bm.sub(a, first.s, second.s), q);
    const k = try bm.mod(a, try bm.mul(a, try bm.sub(a, first.m, second.m), try bm.invMod(a, ds, q)), q);
    const x = try params.keyFromNonce(a, first.m, .{ .r = first.r, .s = first.s }, k);

    const shown = try a.alloc(Shown, sigs.len);
    for (shown, sigs) |*view, sig| {
        view.* = .{ .msg = sig.msg, .r = try bm.hexnum(a, sig.r), .s = try bm.hexnum(a, sig.s), .m = try bm.hexnum(a, sig.m) };
    }
    const fingerprint = try dsa.fingerprint(a, x);
    return .{ .answer = fingerprint, .data = try json.from(a, .{
        .signatures = shown,
        .pairs = pairs.items,
        .used = [2]usize{ i, j },
        .k = try bm.hexnum(a, k),
        .x = try bm.hexnum(a, x),
        .public_key_matches = bm.eql(try bm.powMod(a, params.g, x, params.p), try bm.fromHex(a, y_hex)),
        .fingerprint = fingerprint,
        .fingerprint_ok = std.mem.eql(u8, fingerprint, expected_fingerprint),
    }) };
}
