//! Challenge 51 — Compression Ratio Side-Channel Attacks.
//!
//! The request is compressed before it is encrypted, and encryption does not hide length. If our
//! injected text repeats part of the secret cookie, the request compresses better and gets shorter.
//! Guessing the cookie one character at a time and watching the length reveals it.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const deflate = @import("deflate.zig");

const session_id = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=";
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
// Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
// bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
const shifters: [128]u8 = blk: {
    var out: [128]u8 = undefined;
    for (&out, 0..) |*c, i| c.* = 144 + (if (i < 112) i * 37 % 112 else ((i - 112) * 41 + 3) % 112);
    break :blk out;
};
const probe = "~"; // a character that cannot be the next cookie character: the size of a wrong guess
const max_len = 64;

fn request(a: lib.Allocator, payload: []const u8) ![]u8 {
    return std.fmt.allocPrint(a, "POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=" ++ session_id ++
        "\r\nContent-Length: {d}\r\n\r\n{s}", .{ payload.len, payload });
}

const Mode = enum { stream, cbc };

const Oracle = struct {
    rng: *lib.Rng,
    mode: Mode,
    calls: usize = 0,
    scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator), // per-request temporaries

    fn query(self: *Oracle, parts: []const []const u8) !usize {
        self.calls += 1;
        _ = self.scratch.reset(.retain_capacity);
        const t = self.scratch.allocator();
        const packed_data = try deflate.compress(t, try request(t, try std.mem.concat(t, u8, parts)));
        const key = try self.rng.bytes(t, 16); // a fresh key and IV for every request
        return switch (self.mode) {
            .stream => (try lib.ctr(t, key, 0, packed_data)).len,
            .cbc => (try lib.cbcEncrypt(t, key, try self.rng.bytes(t, 16), try lib.pkcs7Pad(t, packed_data, 16))).len,
        };
    }
};

const Step = struct { pos: usize, char: []const u8, shift: usize, size: usize, wrong_size: usize };
const Result = struct { recovered: []const u8, correct: bool, queries: usize, steps: []const Step };

/// Recovers the cookie one character at a time, with one trace entry per character.
fn recover(a: lib.Allocator, oracle: *Oracle) !Result {
    var known: std.ArrayList(u8) = .empty;
    var steps: std.ArrayList(Step) = .empty;
    while (known.items.len < max_len) {
        const base = try std.mem.concat(a, u8, &.{ "sessionid=", known.items });
        var winner: ?usize = null;
        var previous: usize = 0;
        var wrong: usize = 0;
        var low: usize = 0;
        var shift: usize = 0;
        while (shift < shifters.len) : (shift += 1) {
            const pad = shifters[0..shift];
            wrong = try oracle.query(&.{ pad, base, probe });
            const crossed = shift == 0 or wrong > previous;
            previous = wrong;
            if (!crossed) continue; // a wrong guess still fits in the same number of blocks: no signal here
            // A wrong guess has just spilled into a new byte or block; the right one may still fit.
            var sizes: [alphabet.len]usize = undefined;
            for (&sizes, alphabet) |*size, c| size.* = try oracle.query(&.{ pad, base, &.{c} });
            low = std.mem.min(usize, &sizes);
            if (low < wrong and std.mem.count(usize, &sizes, &.{low}) == 1) {
                winner = std.mem.findScalar(usize, &sizes, low);
                break;
            }
        }
        const c = alphabet[winner orelse break]; // nothing stands out: the cookie has ended
        try known.append(a, c);
        try steps.append(a, .{ .pos = known.items.len - 1, .char = try a.dupe(u8, &.{c}), .shift = shift, .size = low, .wrong_size = wrong });
        if (c == '=' and known.items.len % 4 == 0) break; // base64 padding marks the end
    }
    return .{
        .recovered = known.items,
        .correct = std.mem.eql(u8, known.items, session_id),
        .queries = oracle.calls,
        .steps = steps.items,
    };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(51);
    var stream: Oracle = .{ .rng = &rng, .mode = .stream };
    defer stream.scratch.deinit();
    const stream_result = try recover(a, &stream);
    var cbc: Oracle = .{ .rng = &rng, .mode = .cbc };
    defer cbc.scratch.deinit();
    const cbc_result = try recover(a, &cbc);

    const empty = try request(a, "");
    return .{ .answer = stream_result.recovered, .data = try json.from(a, .{
        .request_len = empty.len,
        .compressed_len = (try deflate.compress(a, empty)).len,
        .alphabet = alphabet.len,
        .stream = stream_result,
        .cbc = cbc_result,
    }) };
}
