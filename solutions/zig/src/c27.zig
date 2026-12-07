//! Challenge 27 — Recover the key from CBC with IV=Key.
//!
//! If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
//! P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const message = "comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon";

const Receiver = struct {
    key: []const u8,

    /// Null if the message is accepted; otherwise the decrypted bytes, which the error message
    /// carries, as real systems often do.
    fn receive(self: Receiver, a: lib.Allocator, ct: []const u8) !?[]const u8 {
        const plain = try lib.cbcDecrypt(a, self.key, self.key, ct); // the bug: the key doubles as the IV
        for (plain) |b| {
            if (b > 127) return plain;
        }
        return null;
    }
};

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(27);
    const receiver: Receiver = .{ .key = try rng.bytes(a, 16) };
    const ct = try lib.cbcEncrypt(a, receiver.key, receiver.key, try lib.pkcs7Pad(a, message, 16));
    const c = try lib.blocks(a, ct);
    const zero_block: lib.Block = @splat(0);
    const forged = try std.mem.concat(a, u8, &.{ c[0], &zero_block, c[0], ct[3 * 16 ..] });

    const leaked = try receiver.receive(a, forged) orelse return error.NothingLeaked;
    const p = try lib.blocks(a, leaked);
    const key = try lib.xor(a, p[0], p[2]);

    const decrypted = try lib.cbcDecrypt(a, key, key, ct);
    return .{ .answer = try lib.hex(a, key), .data = try json.from(a, .{
        .cipher = try lib.hexList(a, c),
        .forged = try lib.hexBlocks(a, forged),
        .error_plain = try lib.hexList(a, p),
        .key = try lib.hex(a, key),
        .correct = std.mem.eql(u8, key, receiver.key),
        .decrypted_with_key = try lib.latin1(a, decrypted[0..message.len]),
    }) };
}
