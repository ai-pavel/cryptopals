//! A simulated server with a timing leak, shared by challenges 31 and 32.
//!
//! Instead of a real web server and real sleeping, the server reports how long the request "took" on
//! a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code is
//! the same as against a real server, but the run is instant and identical in every language.
const std = @import("std");
const lib = @import("lib.zig");
const hashes = @import("hashes.zig");

pub const base_us = 1000; // fixed cost of a request, microseconds
pub const jitter_us = 2000; // network and scheduling noise: uniform 0..jitter_us

pub const Response = struct { ok: bool, elapsed_us: u64 };

pub const Server = struct {
    rng: lib.Rng,
    delay_us: u64,
    expected: [20]u8, // the valid signature, never sent to the client
    requests: u64 = 0,
    clock_us: u64 = 0, // total virtual time spent waiting for answers

    pub fn init(a: lib.Allocator, seed: u32, delay_us: u64, file: []const u8) !Server {
        var rng = lib.Rng.init(seed);
        const expected = try hashes.hmacSha1(a, try rng.bytes(a, 16), file);
        return .{ .rng = rng, .delay_us = delay_us, .expected = expected };
    }

    /// HTTP 200 or not, and the elapsed time. The comparison stops at the first wrong byte.
    pub fn request(self: *Server, signature: []const u8) Response {
        self.requests += 1;
        var elapsed: u64 = base_us + self.rng.randint(0, jitter_us);
        var ok = true;
        for (self.expected, signature) |x, y| {
            elapsed += self.delay_us; // the "sleep" after each byte comparison
            if (x != y) {
                ok = false;
                break;
            }
        }
        self.clock_us += elapsed;
        return .{ .ok = ok, .elapsed_us = elapsed };
    }
};

pub const Step = struct { pos: usize, byte: u8, total_us: u64, margin_us: i64, totals: []const u64 };
pub const Result = struct { signature: [20]u8, steps: []const Step };

/// Recovers the signature byte by byte: the right byte makes the request slower.
///
/// Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
/// says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
pub fn attack(a: lib.Allocator, server: *Server, rounds: usize) !Result {
    var known: [20]u8 = @splat(0);
    const steps = try a.alloc(Step, known.len);
    for (steps, 0..) |*step, pos| {
        const totals = try a.alloc(u64, 256);
        var accepted: ?u8 = null;
        for (totals, 0..) |*total, guess| {
            known[pos] = @intCast(guess);
            total.* = 0;
            for (0..rounds) |_| {
                const response = server.request(&known);
                total.* += response.elapsed_us;
                if (response.ok and accepted == null) accepted = known[pos];
            }
        }
        var best: u8 = 0; // the slowest; ties go to the smaller byte
        for (totals, 0..) |total, guess| {
            if (total > totals[best]) best = @intCast(guess);
        }
        if (accepted) |byte| best = byte;
        var runner_up: u64 = 0;
        for (totals, 0..) |total, guess| {
            if (guess != best) runner_up = @max(runner_up, total);
        }
        known[pos] = best;
        step.* = .{
            .pos = pos,
            .byte = best,
            .total_us = totals[best],
            .margin_us = @as(i64, @intCast(totals[best])) - @as(i64, @intCast(runner_up)),
            .totals = totals,
        };
    }
    return .{ .signature = known, .steps = steps };
}
