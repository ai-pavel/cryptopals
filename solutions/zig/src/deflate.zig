//! A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.
//!
//! Every language's standard zlib produces slightly different output, so challenge 51 uses this
//! implementation instead: the compressed length is then the same everywhere.
//! Its output is a valid raw DEFLATE stream that any inflater can read.
const std = @import("std");
const lib = @import("lib.zig");

const length_base = [_]u16{ 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
const length_extra = [_]u5{ 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
const dist_base = [_]u16{ 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
const dist_extra = [_]u5{ 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

const BitWriter = struct {
    out: std.ArrayList(u8) = .empty,
    acc: u64 = 0,
    n: u6 = 0,

    /// Appends `count` bits, least significant first (how DEFLATE packs extra bits).
    fn bits(self: *BitWriter, a: lib.Allocator, value: u64, count: u5) !void {
        self.acc |= value << self.n;
        self.n += count;
        while (self.n >= 8) {
            try self.out.append(a, @truncate(self.acc));
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// Appends a Huffman code, most significant bit first.
    fn code(self: *BitWriter, a: lib.Allocator, value: u64, count: u5) !void {
        var i = count;
        while (i > 0) {
            i -= 1;
            try self.bits(a, (value >> i) & 1, 1);
        }
    }

    fn finish(self: *BitWriter, a: lib.Allocator) ![]u8 {
        if (self.n > 0) try self.out.append(a, @truncate(self.acc));
        return self.out.items;
    }
};

/// A literal/length symbol in the fixed Huffman code.
fn symbol(w: *BitWriter, a: lib.Allocator, sym: u64) !void {
    if (sym < 144) {
        try w.code(a, 0x30 + sym, 8);
    } else if (sym < 256) {
        try w.code(a, 0x190 + sym - 144, 9);
    } else if (sym < 280) {
        try w.code(a, sym - 256, 7);
    } else {
        try w.code(a, 0xC0 + sym - 280, 8);
    }
}

fn find(base: []const u16, value: usize) usize {
    var i = base.len - 1;
    while (base[i] > value) i -= 1;
    return i;
}

fn prefix(data: []const u8, i: usize) u24 {
    return std.mem.readInt(u24, data[i..][0..3], .big);
}

pub fn compress(a: lib.Allocator, data: []const u8) ![]u8 {
    var w: BitWriter = .{};
    try w.bits(a, 1, 1); // last block
    try w.bits(a, 1, 2); // fixed Huffman codes
    // 3-byte sequence -> positions where it occurred, oldest first
    var seen = std.AutoHashMap(u24, std.ArrayList(usize)).init(a);
    const n = data.len;
    var i: usize = 0;
    while (i < n) {
        var best_len: usize = 0;
        var best_dist: usize = 0;
        if (i + 3 <= n) {
            if (seen.get(prefix(data, i))) |positions| {
                var c = positions.items.len;
                while (c > 0) { // nearest candidates first
                    c -= 1;
                    const j = positions.items[c];
                    var length: usize = 3;
                    while (length < 258 and i + length < n and data[j + length] == data[i + length]) length += 1;
                    if (length > best_len) { // a tie keeps the nearer match
                        best_len = length;
                        best_dist = i - j;
                    }
                }
            }
        }
        var step: usize = 1;
        if (best_len > 0) {
            const li = find(&length_base, best_len);
            try symbol(&w, a, 257 + li);
            try w.bits(a, best_len - length_base[li], length_extra[li]);
            const di = find(&dist_base, best_dist);
            try w.code(a, di, 5);
            try w.bits(a, best_dist - dist_base[di], dist_extra[di]);
            step = best_len;
        } else {
            try symbol(&w, a, data[i]);
        }
        for (i..i + step) |k| { // index every position we pass
            if (k + 3 <= n) {
                const entry = try seen.getOrPut(prefix(data, k));
                if (!entry.found_existing) entry.value_ptr.* = .empty;
                try entry.value_ptr.append(a, k);
            }
        }
        i += step;
    }
    try symbol(&w, a, 256); // end of block
    return w.finish(a);
}
