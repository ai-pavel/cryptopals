//! Runs one challenge: .build/zig/cryptopals <number>.
//!
//! Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
const std = @import("std");
const lib = @import("lib.zig");

/// Indexed by challenge number minus one; `null` marks a challenge without a Zig solution.
const solvers = [_]?*const lib.Solver{
    @import("c01.zig").solve, @import("c02.zig").solve, @import("c03.zig").solve, @import("c04.zig").solve,
    @import("c05.zig").solve, @import("c06.zig").solve, @import("c07.zig").solve, @import("c08.zig").solve,
    @import("c09.zig").solve, @import("c10.zig").solve, @import("c11.zig").solve, @import("c12.zig").solve,
    @import("c13.zig").solve, @import("c14.zig").solve, @import("c15.zig").solve, @import("c16.zig").solve,
    @import("c17.zig").solve, @import("c18.zig").solve, @import("c19.zig").solve, @import("c20.zig").solve,
    @import("c21.zig").solve, @import("c22.zig").solve, @import("c23.zig").solve, @import("c24.zig").solve,
    @import("c25.zig").solve, @import("c26.zig").solve, @import("c27.zig").solve, @import("c28.zig").solve,
    @import("c29.zig").solve, @import("c30.zig").solve, @import("c31.zig").solve, @import("c32.zig").solve,
    @import("c33.zig").solve, @import("c34.zig").solve, @import("c35.zig").solve, @import("c36.zig").solve,
    @import("c37.zig").solve, @import("c38.zig").solve, @import("c39.zig").solve, @import("c40.zig").solve,
    @import("c41.zig").solve, @import("c42.zig").solve, @import("c43.zig").solve, @import("c44.zig").solve,
    @import("c45.zig").solve, @import("c46.zig").solve, @import("c47.zig").solve, @import("c48.zig").solve,
    @import("c49.zig").solve, @import("c50.zig").solve, @import("c51.zig").solve, @import("c52.zig").solve,
    @import("c53.zig").solve, @import("c54.zig").solve, @import("c55.zig").solve, null,
    @import("c57.zig").solve, @import("c58.zig").solve, @import("c59.zig").solve, null,
    @import("c61.zig").solve, null,                     null,                     null,
    null,                     null,
};

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator(); // one arena for the whole run, freed on exit
    const io = init.io;

    const args = try init.minimal.args.toSlice(a);
    if (args.len != 2) return error.Usage;
    const n = try std.fmt.parseInt(usize, args[1], 10);
    if (n < 1 or n > solvers.len) return error.UnknownChallenge;
    const solve = solvers[n - 1] orelse return error.NotImplemented;

    const start = std.Io.Timestamp.now(io, .awake);
    const solution = try solve(a, io);
    const elapsed_us = start.durationTo(std.Io.Timestamp.now(io, .awake)).toMicroseconds();

    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    try std.json.Stringify.value(.{
        .challenge = n,
        .language = "zig",
        .answer = solution.answer,
        .elapsed_us = elapsed_us,
        .data = solution.data,
    }, .{}, &stdout.interface);
    try stdout.interface.flush();
}
