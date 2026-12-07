//! Challenge 43 — DSA key recovery from nonce.
//!
//! The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
//! k until g^k mod p mod q equals r, then solve the signing equation for the private key.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");
const dsa = @import("dsa.zig");

const message = "For those that envy a MC it can be hazardous to your health\n" ++
    "So be friendly, a matter of life and death, just like a etch-a-sketch\n";
const y_hex =
    "84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc" ++
    "d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb" ++
    "095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17";
const r_dec = "548099063082341131477253921760299949438196259240";
const s_dec = "857042759984254168557880549501802188789837994940";
const expected_fingerprint = "0954edd5e0afe5542a4adf012611a91912a3ec16";

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const params = try dsa.Params.init(a);
    const p, const q, const g = .{ params.p, params.q, params.g };

    // Our own DSA works: sign and verify with a fresh key.
    var rng = lib.Rng.init(43);
    const x_own = try bm.add(a, 1, try bm.randBelow(a, &rng, try bm.sub(a, q, 1)));
    const k_own = try bm.add(a, 1, try bm.randBelow(a, &rng, try bm.sub(a, q, 1)));
    const h_own = try dsa.digest(a, "hello, DSA");
    const own_sig = try params.sign(a, x_own, h_own, k_own, g, true);
    const y_own = try bm.powMod(a, g, x_own, p);

    // The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
    const h = try dsa.digest(a, message);
    const sig: dsa.Signature = .{ .r = try bm.fromDec(a, r_dec), .s = try bm.fromDec(a, s_dec) };
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator); // per-step temporaries
    defer scratch.deinit();
    var found: i64 = -1;
    var gk = try bm.big(a, 1);
    for (1..1 << 16) |k| {
        _ = scratch.reset(.retain_capacity);
        const t = scratch.allocator();
        try gk.copy((try bm.mod(t, try bm.mul(t, gk, g), p)).toConst());
        if (bm.eql(try bm.mod(t, gk, q), sig.r)) {
            found = @intCast(k);
            break;
        }
    }
    const x = try params.keyFromNonce(a, h, sig, try bm.big(a, found));
    const resigned = try params.sign(a, x, h, try bm.big(a, found), g, true);

    const fingerprint = try dsa.fingerprint(a, x);
    return .{ .answer = fingerprint, .data = try json.from(a, .{
        .digest = try bm.hexnum(a, h),
        .own = .{
            .r = try bm.hexnum(a, own_sig.r),
            .s = try bm.hexnum(a, own_sig.s),
            .valid = try params.verify(a, y_own, h_own, own_sig, g, true),
            .tampered_valid = try params.verify(a, y_own, try bm.add(a, h_own, 1), own_sig, g, true),
            .key_from_known_nonce = bm.eql(try params.keyFromNonce(a, h_own, own_sig, k_own), x_own),
        },
        .k = found,
        .x = try bm.hexnum(a, x),
        .public_key_matches = bm.eql(try bm.powMod(a, g, x, p), try bm.fromHex(a, y_hex)),
        .resigned_matches = bm.eql(resigned.r, sig.r) and bm.eql(resigned.s, sig.s),
        .fingerprint = fingerprint,
        .fingerprint_ok = std.mem.eql(u8, fingerprint, expected_fingerprint),
    }) };
}
