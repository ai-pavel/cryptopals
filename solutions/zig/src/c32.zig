//! Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.
//!
//! With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
//! not enough. Repeating each measurement and comparing the totals averages the noise away.
const json = @import("json.zig");
const lib = @import("lib.zig");
const timing = @import("timing.zig");

const file = "foo";
const delay_us = 500;
const rounds = 80;

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    // First show that the challenge 31 method (a single measurement) now fails.
    var naive_server = try timing.Server.init(a, 32, delay_us, file);
    const naive = try timing.attack(a, &naive_server, 1);
    const naive_ok = naive_server.request(&naive.signature).ok;
    var naive_prefix: usize = 0;
    while (naive_prefix < 20 and naive.signature[naive_prefix] == naive_server.expected[naive_prefix]) naive_prefix += 1;

    var server = try timing.Server.init(a, 32, delay_us, file);
    const result = try timing.attack(a, &server, rounds);
    const response = server.request(&result.signature);
    const signature = try lib.hex(a, &result.signature);
    return .{ .answer = signature, .data = try json.from(a, .{
        .file = file,
        .delay_us = delay_us,
        .jitter_us = timing.jitter_us,
        .naive = .{ .rounds = 1, .accepted = naive_ok, .correct_bytes = naive_prefix },
        .rounds = rounds,
        .steps = result.steps,
        .requests = server.requests,
        .real_time_s = server.clock_us / 1_000_000,
        .signature = signature,
        .accepted = response.ok,
    }) };
}
