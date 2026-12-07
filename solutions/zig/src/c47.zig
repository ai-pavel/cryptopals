//! Challenge 47 — Bleichenbacher's PKCS 1.5 Padding Oracle (Simple Case).
//!
//! The server reveals whether a decrypted block starts with 00 02. Multiplying the ciphertext by
//! chosen numbers and watching that one bit narrows the plaintext down to a single value.
const lib = @import("lib.zig");
const bb98 = @import("bb98.zig");

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    return bb98.run(a, 4743, 128, "kick it, CC");
}
