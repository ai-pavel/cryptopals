//! Challenge 48 — Bleichenbacher's PKCS 1.5 Padding Oracle (Complete Case).
//!
//! The same attack on a larger modulus, where several candidate intervals can survive a
//! round; that needs step 2b and the multi-interval form of step 3. With the seed used here
//! only one interval survives each round, so those branches exist but do not run.
const lib = @import("lib.zig");
const bb98 = @import("bb98.zig");

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    return bb98.run(a, 4804, 384, "kick it, CC");
}
