//! Challenge 25 — Break "random access read/write" AES CTR.
//!
//! An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
//! ciphertext makes it return the keystream itself.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const nonce = 0;

const Server = struct {
    key: []const u8,

    /// The exposed API: replace plaintext bytes at offset and return the new ciphertext.
    fn edit(self: Server, a: lib.Allocator, ct: []const u8, offset: usize, new_text: []const u8) ![]u8 {
        const plain = try lib.ctr(a, self.key, nonce, ct);
        @memcpy(plain[offset..][0..new_text.len], new_text);
        return lib.ctr(a, self.key, nonce, plain);
    }
};

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(25);
    const server: Server = .{ .key = try rng.bytes(a, 16) };
    const encrypted = try lib.readBase64(a, io, "data/25.txt");
    const secret = try lib.pkcs7Unpad(try lib.ecbDecrypt(a, "YELLOW SUBMARINE", encrypted));
    const ct = try lib.ctr(a, server.key, nonce, secret);

    const keystream = try server.edit(a, ct, 0, try lib.zeros(a, ct.len)); // zeros XOR keystream = keystream
    const recovered = try lib.xor(a, ct, keystream);

    return .{ .answer = lib.firstLine(recovered), .data = try json.from(a, .{
        .length = ct.len,
        .ciphertext_head = try lib.hex(a, ct[0..32]),
        .keystream_head = try lib.hex(a, keystream[0..32]),
        .plaintext_head = try lib.hex(a, recovered[0..32]),
        .edits = 1,
        .plaintext = recovered,
        .correct = std.mem.eql(u8, recovered, secret),
    }) };
}
