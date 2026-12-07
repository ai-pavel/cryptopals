//! Challenge 18 — Implement CTR, the stream cipher mode.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const key = "YELLOW SUBMARINE";
const ciphertext_base64 = "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==";

const Step = struct { counter: []const u8, keystream: []const u8, ct: []const u8, pt: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    const ct = try lib.base64Decode(a, ciphertext_base64);
    const cipher = lib.Aes.init(key);
    const blocks = try lib.blocks(a, ct);
    const steps = try a.alloc(Step, blocks.len);
    const text = try a.alloc(u8, ct.len);
    for (steps, blocks, 0..) |*step, block, i| {
        const counter = lib.counterBlock(0, i); // nonce || block number
        const stream = cipher.encryptBlock(&counter);
        const pt = text[i * 16 ..][0..block.len];
        for (pt, block, stream[0..block.len]) |*p, c, k| p.* = c ^ k;
        step.* = .{
            .counter = try lib.hex(a, &counter),
            .keystream = try lib.hex(a, stream[0..block.len]),
            .ct = try lib.hex(a, block),
            .pt = try lib.hex(a, pt),
        };
    }
    const roundtrip = std.mem.eql(u8, try lib.ctr(a, key, 0, text), ct); // the library-style helper agrees
    return .{ .answer = text, .data = try json.from(a, .{
        .key = key,
        .nonce = 0,
        .steps = steps,
        .plaintext = text,
        .roundtrip = roundtrip,
    }) };
}
