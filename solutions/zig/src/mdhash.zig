//! A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.
//!
//! The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
//! Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).
const std = @import("std");
const lib = @import("lib.zig");
const aes = std.crypto.core.aes;

const Cipher = aes.AesEncryptCtx(aes.Aes128);

/// The i-th candidate message block: just the counter as 16 bytes.
pub fn block(i: u64) lib.Block {
    var out: lib.Block = undefined;
    std.mem.writeInt(u128, &out, i, .big);
    return out;
}

/// Block numbers a, b with C(h1, block(a)) == C(h2, block(b)), the common output, candidates tried.
pub const Collision = struct { a: u64, b: u64, output: u32, tries: u64 };

pub const Hash = struct {
    round_keys: std.AutoHashMap(u32, Cipher), // expanded AES keys, one per state seen
    calls: u64 = 0, // how many times the compression function ran

    pub fn init(a: lib.Allocator) Hash {
        return .{ .round_keys = .init(a) };
    }

    pub fn compress(self: *Hash, h: u32, data: []const u8, bits: u5) !u32 {
        self.calls += 1;
        const entry = try self.round_keys.getOrPut(h);
        if (!entry.found_existing) {
            var key: lib.Block = @splat(0);
            std.mem.writeInt(u32, key[0..4], h, .big);
            entry.value_ptr.* = aes.Aes128.initEnc(key);
        }
        var out: lib.Block = undefined;
        entry.value_ptr.encrypt(&out, data[0..16]);
        return std.mem.readInt(u32, out[0..4], .big) >> @intCast(32 - @as(u6, bits));
    }

    /// Runs whole 16-byte blocks through the compression function, without the final padding.
    pub fn absorb(self: *Hash, h: u32, data: []const u8, bits: u5) !u32 {
        var s = h;
        var i: usize = 0;
        while (i < data.len) : (i += 16) s = try self.compress(s, data[i..][0..16], bits);
        return s;
    }

    /// The padding block carries the message length — the Merkle–Damgård strengthening.
    pub fn finish(self: *Hash, h: u32, total_len: usize, bits: u5) !u32 {
        return self.compress(h, &block(total_len), bits);
    }

    pub fn md(self: *Hash, data: []const u8, h: u32, bits: u5) !u32 {
        return self.finish(try self.absorb(h, data, bits), data.len, bits);
    }

    /// Finds a collision between the two states; with h1 == h2 it finds two different blocks.
    pub fn collide(self: *Hash, a: lib.Allocator, h1: u32, h2: u32, bits: u5) !Collision {
        var seen1 = std.AutoHashMap(u32, u64).init(a);
        var seen2 = std.AutoHashMap(u32, u64).init(a);
        var t: u64 = 0;
        while (true) : (t += 1) {
            const x = try self.compress(h1, &block(t), bits);
            if (h1 == h2) {
                if (seen1.get(x)) |first| return .{ .a = first, .b = t, .output = x, .tries = t + 1 };
                try seen1.put(x, t);
            } else {
                const y = try self.compress(h2, &block(t), bits);
                _ = try seen1.getOrPutValue(x, t);
                _ = try seen2.getOrPutValue(y, t);
                if (seen2.get(x)) |other| return .{ .a = t, .b = other, .output = x, .tries = t + 1 };
                if (seen1.get(y)) |other| return .{ .a = other, .b = t, .output = y, .tries = t + 1 };
            }
        }
    }
};
