//! Challenge 10 — Implement CBC mode on top of the single-block AES primitive.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const key = "YELLOW SUBMARINE";
const iv: [16]u8 = @splat(0);

const Step = struct { ct: []const u8, dec: []const u8, prev: []const u8, pt: []const u8 };

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    const ct = try lib.readBase64(a, io, "data/10.txt");

    const cipher = lib.Aes.init(key);
    const steps = try a.alloc(Step, ct.len / 16);
    const padded = try a.alloc(u8, ct.len);
    var prev: []const u8 = &iv;
    for (steps, try lib.blocks(a, ct), 0..) |*step, block, i| {
        const dec = cipher.decryptBlock(block); // AES^-1 of the ciphertext block
        const pt = try lib.xor(a, &dec, prev); // XOR with the previous ciphertext block
        step.* = .{
            .ct = try lib.hex(a, block),
            .dec = try lib.hex(a, &dec),
            .prev = try lib.hex(a, prev),
            .pt = try lib.hex(a, pt),
        };
        @memcpy(padded[i * 16 ..][0..16], pt);
        prev = block;
    }
    const plaintext = try lib.pkcs7Unpad(padded);

    return .{ .answer = lib.firstLine(plaintext), .data = try json.from(a, .{
        .key = key,
        .iv = try lib.hex(a, &iv),
        .steps = steps,
        .plaintext = plaintext,
        // Encrypting again gives the file back.
        .roundtrip = std.mem.eql(u8, try lib.cbcEncrypt(a, key, &iv, padded), ct),
    }) };
}
