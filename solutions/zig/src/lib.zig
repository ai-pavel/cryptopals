//! Shared primitives for the cryptopals solutions (Zig).
//!
//! Everything allocates from the arena passed in as `a`; nothing is freed individually.
const std = @import("std");
const json = @import("json.zig");
const aes = std.crypto.core.aes;

pub const Allocator = std.mem.Allocator;
pub const Io = std.Io;

/// What every challenge returns: the answer and the data for the visualization.
pub const Solution = struct { answer: []const u8, data: json.Value };
pub const Solver = fn (a: Allocator, io: Io) anyerror!Solution;

// ---------------------------------------------------------------- text scoring

/// English letter frequencies in per mille, 'a' to 'z'.
const letter_freq = [26]i64{
    82, 15, 28, 43, 127, 22, 20, 61, 70, 2,  8, 40, 24,
    67, 75, 19, 1,  60,  63, 91, 28, 10, 24, 2, 20, 1,
};
const space_freq = 130; // the space is the most frequent character
const penalty = -200; // non-printable byte

pub const byte_score: [256]i64 = blk: {
    var table: [256]i64 = undefined;
    for (&table, 0..) |*entry, b| {
        const lower = std.ascii.toLower(b);
        entry.* = if (b != '\n' and (b < 32 or b > 126))
            penalty
        else if (std.ascii.isLower(lower))
            letter_freq[lower - 'a']
        else if (b == ' ')
            space_freq
        else
            0;
    }
    break :blk table;
};

/// Integer measure of how English-like the data is, identical in every language.
pub fn score(data: []const u8) i64 {
    var total: i64 = 0;
    for (data) |b| total += byte_score[b];
    return total;
}

// ---------------------------------------------------------------- XOR

pub fn xorSingle(a: Allocator, data: []const u8, key: u8) ![]u8 {
    const out = try a.alloc(u8, data.len);
    for (out, data) |*o, b| o.* = b ^ key;
    return out;
}

pub fn xorRepeat(a: Allocator, data: []const u8, key: []const u8) ![]u8 {
    const out = try a.alloc(u8, data.len);
    for (out, data, 0..) |*o, b, i| o.* = b ^ key[i % key.len];
    return out;
}

pub fn zeros(a: Allocator, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    @memset(out, 0);
    return out;
}

/// XOR of two byte strings, cut to the shorter one.
pub fn xor(a: Allocator, x: []const u8, y: []const u8) ![]u8 {
    const out = try a.alloc(u8, @min(x.len, y.len));
    for (out, 0..) |*o, i| o.* = x[i] ^ y[i];
    return out;
}

pub const KeyScore = struct { key: u8, score: i64 };

/// Best single-byte key. On a tie the smaller key wins.
pub fn bestSingle(data: []const u8) KeyScore {
    var best: KeyScore = .{ .key = 0, .score = score(data) };
    for (1..256) |key| {
        var s: i64 = 0;
        for (data) |b| s += byte_score[b ^ key];
        if (s > best.score) best = .{ .key = @intCast(key), .score = s };
    }
    return best;
}

// How often each letter starts an English word, in per mille, 'a' to 'z'.
const first_freq = [26]i64{
    117, 44, 52, 32, 28, 40, 16,  42, 73, 5,  9, 24, 38,
    23,  76, 43, 2,  28, 67, 160, 12, 8,  55, 1, 8,  1,
};

/// Score for bytes that each start a line: capital letters, weighted by word-initial frequency.
///
/// XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
/// equally good keys under `score`. Expecting capitals at the start of a line breaks the tie.
fn firstByteScore(b: u8) i64 {
    if (std.ascii.isUpper(b)) return first_freq[b - 'A'];
    if (std.ascii.isLower(b)) return @divTrunc(first_freq[b - 'a'], 2);
    return byte_score[b];
}

/// Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key.
pub fn bestColumnKey(column: []const u8, first: bool) u8 {
    var best: KeyScore = .{ .key = 0, .score = std.math.minInt(i64) };
    for (0..256) |k| {
        const key: u8 = @intCast(k);
        var s: i64 = 0;
        for (column) |b| s += if (first) firstByteScore(b ^ key) else byte_score[b ^ key];
        if (s > best.score) best = .{ .key = key, .score = s };
    }
    return best.key;
}

pub fn hamming(x: []const u8, y: []const u8) usize {
    var bits: usize = 0;
    for (x, y) |p, q| bits += @popCount(p ^ q);
    return bits;
}

// ---------------------------------------------------------------- encodings and files

pub fn hex(a: Allocator, data: []const u8) ![]u8 {
    const digits = "0123456789abcdef";
    const out = try a.alloc(u8, data.len * 2);
    for (data, 0..) |b, i| {
        out[2 * i] = digits[b >> 4];
        out[2 * i + 1] = digits[b & 15];
    }
    return out;
}

/// Each byte string as hex, the form in which the traces show them.
pub fn hexList(a: Allocator, items: []const []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, items.len);
    for (out, items) |*text, item| text.* = try hex(a, item);
    return out;
}

pub fn unhex(a: Allocator, text: []const u8) ![]u8 {
    return std.fmt.hexToBytes(try a.alloc(u8, text.len / 2), text);
}

/// Decodes base64, skipping line breaks and the '=' padding.
pub fn base64Decode(a: Allocator, text: []const u8) ![]u8 {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    var out: std.ArrayList(u8) = .empty;
    var acc: u32 = 0;
    var bits: u5 = 0;
    for (text) |c| {
        const value = std.mem.findScalar(u8, alphabet, c) orelse continue;
        acc = (acc << 6) | @as(u32, @intCast(value));
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            try out.append(a, @truncate(acc >> bits));
        }
    }
    return out.items;
}

/// Reads a whole file; paths are relative to the repository root.
pub fn readFile(a: Allocator, io: Io, path: []const u8) ![]u8 {
    return Io.Dir.cwd().readFileAlloc(io, path, a, .unlimited);
}

/// Non-empty lines of a file with the surrounding whitespace removed.
pub fn readLines(a: Allocator, io: Io, path: []const u8) ![]const []const u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, try readFile(a, io, path), '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len > 0) try lines.append(a, line);
    }
    return lines.items;
}

pub fn readBase64(a: Allocator, io: Io, path: []const u8) ![]u8 {
    return base64Decode(a, try readFile(a, io, path));
}

/// Every non-empty line of a file, base64-decoded.
pub fn readBase64Lines(a: Allocator, io: Io, path: []const u8) ![]const []const u8 {
    const lines = try readLines(a, io, path);
    const out = try a.alloc([]const u8, lines.len);
    for (out, lines) |*o, line| o.* = try base64Decode(a, line);
    return out;
}

/// Bytes read as latin-1: each byte becomes the Unicode code point of the same value, in UTF-8.
pub fn latin1(a: Allocator, data: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (data) |b| {
        var buf: [2]u8 = undefined;
        try out.appendSlice(a, buf[0..try std.unicode.utf8Encode(b, &buf)]);
    }
    return out.items;
}

/// The text up to the first line break.
pub fn firstLine(text: []const u8) []const u8 {
    return text[0 .. std.mem.findScalar(u8, text, '\n') orelse text.len];
}

// ---------------------------------------------------------------- blocks and padding

pub const block_size = 16;
pub const Block = [block_size]u8;

/// Appends N bytes of value N so the length becomes a multiple of size (a full block if already aligned).
pub fn pkcs7Pad(a: Allocator, data: []const u8, size: usize) ![]u8 {
    const n = size - data.len % size;
    const out = try a.alloc(u8, data.len + n);
    @memcpy(out[0..data.len], data);
    @memset(out[data.len..], @intCast(n));
    return out;
}

pub const PaddingError = error{ BadLength, BadValue, Mismatch };

/// Strips PKCS#7 padding of 16-byte blocks; fails if the padding is malformed.
pub fn pkcs7Unpad(data: []const u8) PaddingError![]const u8 {
    if (data.len == 0 or data.len % block_size != 0) return error.BadLength;
    const n = data[data.len - 1];
    if (n == 0 or n > block_size) return error.BadValue;
    for (data[data.len - n ..]) |b| {
        if (b != n) return error.Mismatch;
    }
    return data[0 .. data.len - n];
}

/// Cuts the data into 16-byte blocks (the last one may be shorter).
pub fn blocks(a: Allocator, data: []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, (data.len + block_size - 1) / block_size);
    for (out, 0..) |*block, i| {
        block.* = data[i * block_size .. @min(data.len, (i + 1) * block_size)];
    }
    return out;
}

/// The same blocks as hex strings, the form in which the traces show them.
pub fn hexBlocks(a: Allocator, data: []const u8) ![]const []const u8 {
    return hexList(a, try blocks(a, data));
}

/// Number of items that duplicate an earlier item.
pub fn countDuplicates(items: []const []const u8) usize {
    var repeats: usize = 0;
    for (items, 0..) |item, i| {
        for (items[0..i]) |earlier| {
            if (std.mem.eql(u8, item, earlier)) {
                repeats += 1;
                break;
            }
        }
    }
    return repeats;
}

/// Number of 16-byte blocks that duplicate an earlier block.
pub fn countRepeats(a: Allocator, data: []const u8) !usize {
    return countDuplicates(try blocks(a, data));
}

// ---------------------------------------------------------------- AES-128

/// The single-block AES primitive from the standard library; the modes below are written by hand.
pub const Aes = struct {
    enc: aes.AesEncryptCtx(aes.Aes128),
    dec: aes.AesDecryptCtx(aes.Aes128),

    pub fn init(key: []const u8) Aes {
        const k: Block = key[0..block_size].*;
        return .{ .enc = aes.Aes128.initEnc(k), .dec = aes.Aes128.initDec(k) };
    }

    pub fn encryptBlock(self: Aes, block: []const u8) Block {
        var out: Block = undefined;
        self.enc.encrypt(&out, block[0..block_size]);
        return out;
    }

    pub fn decryptBlock(self: Aes, block: []const u8) Block {
        var out: Block = undefined;
        self.dec.decrypt(&out, block[0..block_size]);
        return out;
    }
};

pub fn ecbEncrypt(a: Allocator, key: []const u8, data: []const u8) ![]u8 {
    const cipher = Aes.init(key);
    const out = try a.alloc(u8, data.len);
    var i: usize = 0;
    while (i < data.len) : (i += block_size) {
        out[i..][0..block_size].* = cipher.encryptBlock(data[i..]);
    }
    return out;
}

pub fn ecbDecrypt(a: Allocator, key: []const u8, data: []const u8) ![]u8 {
    const cipher = Aes.init(key);
    const out = try a.alloc(u8, data.len);
    var i: usize = 0;
    while (i < data.len) : (i += block_size) {
        out[i..][0..block_size].* = cipher.decryptBlock(data[i..]);
    }
    return out;
}

pub fn cbcEncrypt(a: Allocator, key: []const u8, iv: []const u8, data: []const u8) ![]u8 {
    const cipher = Aes.init(key);
    const out = try a.alloc(u8, data.len);
    var prev: Block = iv[0..block_size].*;
    var i: usize = 0;
    while (i < data.len) : (i += block_size) {
        for (&prev, data[i..][0..block_size]) |*p, b| p.* ^= b; // plaintext XOR previous ciphertext
        prev = cipher.encryptBlock(&prev);
        out[i..][0..block_size].* = prev;
    }
    return out;
}

pub fn cbcDecrypt(a: Allocator, key: []const u8, iv: []const u8, data: []const u8) ![]u8 {
    const cipher = Aes.init(key);
    const out = try a.alloc(u8, data.len);
    var prev: []const u8 = iv;
    var i: usize = 0;
    while (i < data.len) : (i += block_size) {
        const dec = cipher.decryptBlock(data[i..]);
        for (out[i..][0..block_size], dec, prev[0..block_size]) |*o, d, p| o.* = d ^ p;
        prev = data[i..];
    }
    return out;
}

/// CTR counter block: 64-bit little-endian nonce || 64-bit little-endian block number.
pub fn counterBlock(nonce: u64, index: u64) Block {
    var block: Block = undefined;
    std.mem.writeInt(u64, block[0..8], nonce, .little);
    std.mem.writeInt(u64, block[8..16], index, .little);
    return block;
}

/// CTR: encrypt a running counter and XOR the result with the data. The same call decrypts.
pub fn ctr(a: Allocator, key: []const u8, nonce: u64, data: []const u8) ![]u8 {
    const cipher = Aes.init(key);
    const out = try a.alloc(u8, data.len);
    var i: usize = 0;
    while (i < data.len) : (i += block_size) {
        const stream = cipher.encryptBlock(&counterBlock(nonce, i / block_size));
        const n = @min(block_size, data.len - i);
        for (out[i..][0..n], data[i..][0..n], stream[0..n]) |*o, b, k| o.* = b ^ k;
    }
    return out;
}

// ---------------------------------------------------------------- deterministic randomness

/// xorshift32: deterministic "randomness", so every language produces the same trace.
///
/// The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
pub const Rng = struct {
    x: u32,

    pub fn init(seed: u32) Rng {
        const x = seed ^ 0x9E3779B9;
        return .{ .x = if (x == 0) 1 else x };
    }

    pub fn next(self: *Rng) u32 {
        var x = self.x;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.x = x;
        return x;
    }

    /// Uniform-ish integer in [lo, hi].
    pub fn randint(self: *Rng, lo: u32, hi: u32) u32 {
        return lo + self.next() % (hi - lo + 1);
    }

    pub fn bytes(self: *Rng, a: Allocator, n: usize) ![]u8 {
        const out = try a.alloc(u8, n);
        for (out) |*b| b.* = @truncate(self.next() >> 16);
        return out;
    }
};

// ---------------------------------------------------------------- MT19937

/// The four tempering steps, returned one by one so they can be shown.
pub fn temperStages(y: u32) [4]u32 {
    const y1 = y ^ (y >> 11);
    const y2 = y1 ^ ((y1 << 7) & 0x9D2C5680);
    const y3 = y2 ^ ((y2 << 15) & 0xEFC60000);
    return .{ y1, y2, y3, y3 ^ (y3 >> 18) };
}

pub fn temper(y: u32) u32 {
    return temperStages(y)[3];
}

/// Inverts the tempering steps in reverse order; returns each intermediate value.
pub fn untemperStages(y: u32) [4]u32 {
    const y3 = y ^ (y >> 18); // a shift by >= 16 undoes itself in one step
    const y2 = y3 ^ ((y3 << 15) & 0xEFC60000); // same for a left shift by 15 with this mask
    var y1 = y2;
    for (0..4) |_| y1 = y2 ^ ((y1 << 7) & 0x9D2C5680); // a 7-bit shift needs 32/7 rounds to propagate
    var y0 = y1;
    for (0..2) |_| y0 = y1 ^ (y0 >> 11); // an 11-bit shift needs 32/11 rounds
    return .{ y3, y2, y1, y0 };
}

pub fn untemper(y: u32) u32 {
    return untemperStages(y)[3];
}

/// MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.
pub const Mt19937 = struct {
    pub const n = 624;
    const m = 397;

    state: [n]u32,
    index: usize = n,

    pub fn init(seed: u32) Mt19937 {
        var self: Mt19937 = .{ .state = undefined };
        self.state[0] = seed;
        for (1..n) |i| {
            const prev = self.state[i - 1];
            self.state[i] = 1812433253 *% (prev ^ (prev >> 30)) +% @as(u32, @intCast(i));
        }
        return self;
    }

    /// A generator that continues from a full 624-word state (used to clone one).
    pub fn fromState(state: [n]u32) Mt19937 {
        return .{ .state = state };
    }

    fn twist(self: *Mt19937) void {
        const mt = &self.state;
        for (0..n) |i| {
            const y = (mt[i] & 0x80000000) | (mt[(i + 1) % n] & 0x7FFFFFFF);
            mt[i] = mt[(i + m) % n] ^ (y >> 1) ^ (if (y & 1 != 0) @as(u32, 0x9908B0DF) else 0);
        }
        self.index = 0;
    }

    /// Next state word before tempering.
    pub fn raw(self: *Mt19937) u32 {
        if (self.index >= n) self.twist();
        self.index += 1;
        return self.state[self.index - 1];
    }

    pub fn next(self: *Mt19937) u32 {
        return temper(self.raw());
    }
};

/// n keystream bytes: each 32-bit output contributes 4 bytes, least significant first.
pub fn mtKeystream(a: Allocator, seed: u32, n: usize) ![]u8 {
    var gen = Mt19937.init(seed);
    const out = try a.alloc(u8, n);
    var word: [4]u8 = undefined;
    for (out, 0..) |*b, i| {
        if (i % 4 == 0) std.mem.writeInt(u32, &word, gen.next(), .little);
        b.* = word[i % 4];
    }
    return out;
}

/// The MT19937 stream cipher: XOR with the keystream of a 16-bit seed. The same call decrypts.
pub fn mtCrypt(a: Allocator, seed: u32, data: []const u8) ![]u8 {
    return xor(a, data, try mtKeystream(a, seed, data.len));
}
