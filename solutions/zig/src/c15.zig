//! Challenge 15 — PKCS#7 padding validation.
const json = @import("json.zig");
const lib = @import("lib.zig");

const cases = [_][]const u8{
    "ICE ICE BABY\x04\x04\x04\x04",
    "ICE ICE BABY\x05\x05\x05\x05",
    "ICE ICE BABY\x01\x02\x03\x04",
    "YELLOW SUBMARINE" ++ @as([16]u8, @splat(0x10)), // a whole block of padding is valid
    "ICE ICE BABY!!!\x01",
    "ICE ICE BABY\x00\x00\x00\x00", // zero is never a valid padding byte
    "ICE ICE BABY\x04\x04\x04", // not a multiple of the block size
};

const Step = struct { input: []const u8, valid: bool, reason: []const u8, stripped: []const u8 };

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var steps: [cases.len]Step = undefined;
    for (&steps, cases) |*step, case| {
        const input = try lib.hex(a, case);
        if (lib.pkcs7Unpad(case)) |stripped| {
            step.* = .{ .input = input, .valid = true, .reason = "ok", .stripped = stripped };
        } else |err| {
            const reason = switch (err) {
                error.BadLength => "bad_length",
                error.BadValue => "bad_value",
                error.Mismatch => "mismatch",
            };
            step.* = .{ .input = input, .valid = false, .reason = reason, .stripped = "" };
        }
    }
    return .{
        .answer = steps[0].stripped,
        .data = try json.from(a, .{ .steps = @as([]const Step, &steps) }),
    };
}
