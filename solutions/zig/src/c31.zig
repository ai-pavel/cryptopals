//! Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.
//!
//! The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
//! one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
const json = @import("json.zig");
const lib = @import("lib.zig");
const timing = @import("timing.zig");

const file = "foo";
const delay_us = 50_000;

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var server = try timing.Server.init(a, 31, delay_us, file);
    const result = try timing.attack(a, &server, 1);
    const response = server.request(&result.signature);
    const signature = try lib.hex(a, &result.signature);
    const real_time_s = server.clock_us / 1_000_000; // the cost against a server that really sleeps
    return .{ .answer = signature, .data = try json.from(a, .{
        .file = file,
        .delay_us = delay_us,
        .rounds = 1,
        .steps = result.steps,
        .requests = server.requests,
        .signature = signature,
        .accepted = response.ok,
        .real_time_s = real_time_s,
    }) };
}
