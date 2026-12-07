//! Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");
const bm = @import("bigmath.zig");

const Big = bm.Big;
const Allocator = lib.Allocator;

/// 00 02 <non-zero random bytes> 00 <message>, `size` bytes in total.
pub fn pkcs1Pad(a: Allocator, rng: *lib.Rng, message: []const u8, size: usize) ![]u8 {
    var filler: std.ArrayList(u8) = .empty;
    while (filler.items.len < size - 3 - message.len) {
        const b = (try rng.bytes(a, 1))[0];
        if (b != 0) try filler.append(a, b);
    }
    return std.mem.concat(a, u8, &.{ "\x00\x02", filler.items, "\x00", message });
}

/// The server's leak: does the decryption start with 00 02? Also counts the queries.
pub const Oracle = struct {
    key: bm.Key,
    low: Big, // 2B
    high: Big, // 3B
    calls: usize = 0,

    pub fn init(a: Allocator, key: bm.Key) !Oracle {
        const size = (bm.bitLength(key.n) + 7) / 8;
        return .{ .key = key, .low = try bm.shl(a, 2, 8 * (size - 2)), .high = try bm.shl(a, 3, 8 * (size - 2)) };
    }

    pub fn conforming(self: *Oracle, a: Allocator, c: Big) !bool {
        self.calls += 1;
        const m = try bm.rsaDecrypt(a, self.key, c);
        return bm.cmp(m, self.low) != .lt and bm.cmp(m, self.high) == .lt;
    }
};

const Interval = struct {
    lo: Big,
    hi: Big,

    fn lessThan(_: void, x: Interval, y: Interval) bool {
        return switch (bm.cmp(x.lo, y.lo)) {
            .lt => true,
            .gt => false,
            .eq => bm.cmp(x.hi, y.hi) == .lt,
        };
    }
};

/// One query to the oracle: does c * s^e mod n decrypt to a conforming block?
const Probe = struct {
    oracle: *Oracle,
    n: Big,
    e: Big,
    c: Big,
    scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator), // temporaries of one query

    fn works(self: *Probe, s: Big) !bool {
        _ = self.scratch.reset(.retain_capacity);
        const t = self.scratch.allocator();
        return self.oracle.conforming(t, try bm.mod(t, try bm.mul(t, self.c, try bm.powMod(t, s, self.e, self.n)), self.n));
    }
};

pub const Step = struct { round: usize, phase: []const u8, s_bits: usize, intervals: usize, width_bits: usize };
pub const Result = struct { m: Big, steps: []const Step };

/// Returns the padded plaintext as a number and one trace entry per round.
pub fn attack(a: Allocator, n: Big, e: Big, c: Big, oracle: *Oracle) !Result {
    const size = (bm.bitLength(n) + 7) / 8;
    const b = try bm.shl(a, 1, 8 * (size - 2));
    const b2 = try bm.mul(a, 2, b);
    const b3 = try bm.mul(a, 3, b);
    const b3m1 = try bm.sub(a, b3, 1);
    var intervals: std.ArrayList(Interval) = .empty;
    try intervals.append(a, .{ .lo = b2, .hi = b3m1 });
    var steps: std.ArrayList(Step) = .empty;
    var s = try bm.big(a, 0);
    var i: usize = 1;

    var probe: Probe = .{ .oracle = oracle, .n = n, .e = e, .c = c };
    defer probe.scratch.deinit();

    while (true) {
        var phase: []const u8 = undefined;
        if (i == 1) { // step 2a: the first multiplier, from n / 3B up
            phase = "2a";
            s = try bm.ceilDiv(a, n, b3);
            while (!try probe.works(s)) s = try bm.add(a, s, 1);
        } else if (intervals.items.len > 1) { // step 2b: several intervals left, keep counting up
            phase = "2b";
            s = try bm.add(a, s, 1);
            while (!try probe.works(s)) s = try bm.add(a, s, 1);
        } else { // step 2c: one interval, jump straight to good candidates
            phase = "2c";
            const lo, const hi = .{ intervals.items[0].lo, intervals.items[0].hi };
            var r = try bm.ceilDiv(a, try bm.mul(a, 2, try bm.sub(a, try bm.mul(a, hi, s), b2)), n);
            search: while (true) : (r = try bm.add(a, r, 1)) {
                const rn = try bm.mul(a, r, n);
                s = try bm.ceilDiv(a, try bm.add(a, b2, rn), hi);
                const s_max = try bm.floorDiv(a, try bm.add(a, b3m1, rn), lo);
                while (bm.cmp(s, s_max) != .gt) : (s = try bm.add(a, s, 1)) {
                    if (try probe.works(s)) break :search;
                }
            }
        }

        // Step 3: every interval is narrowed by what the new multiplier tells us.
        var merged: std.ArrayList(Interval) = .empty;
        for (intervals.items) |iv| {
            var r = try bm.ceilDiv(a, try bm.add(a, try bm.sub(a, try bm.mul(a, iv.lo, s), b3), 1), n);
            const r_max = try bm.floorDiv(a, try bm.sub(a, try bm.mul(a, iv.hi, s), b2), n);
            while (bm.cmp(r, r_max) != .gt) : (r = try bm.add(a, r, 1)) {
                const rn = try bm.mul(a, r, n);
                const new_lo = try bm.ceilDiv(a, try bm.add(a, b2, rn), s);
                const new_hi = try bm.floorDiv(a, try bm.add(a, b3m1, rn), s);
                const lo = if (bm.cmp(new_lo, iv.lo) == .gt) new_lo else iv.lo;
                const hi = if (bm.cmp(new_hi, iv.hi) == .lt) new_hi else iv.hi;
                if (bm.cmp(lo, hi) != .gt) try merged.append(a, .{ .lo = lo, .hi = hi });
            }
        }
        std.mem.sort(Interval, merged.items, {}, Interval.lessThan);
        intervals = .empty;
        for (merged.items) |iv| { // union of overlapping intervals
            if (intervals.items.len > 0) {
                const last = &intervals.items[intervals.items.len - 1];
                if (bm.cmp(iv.lo, try bm.add(a, last.hi, 1)) != .gt) {
                    if (bm.cmp(iv.hi, last.hi) == .gt) last.hi = iv.hi;
                    continue;
                }
            }
            try intervals.append(a, iv);
        }

        var width = try bm.big(a, 0);
        for (intervals.items) |iv| width = try bm.add(a, width, try bm.sub(a, iv.hi, iv.lo));
        try steps.append(a, .{
            .round = i,
            .phase = phase,
            .s_bits = bm.bitLength(s),
            .intervals = intervals.items.len,
            .width_bits = bm.bitLength(width),
        });
        if (intervals.items.len == 1 and bm.eql(intervals.items[0].lo, intervals.items[0].hi)) {
            return .{ .m = intervals.items[0].lo, .steps = steps.items };
        }
        i += 1;
    }
}

/// The message after the 00 02 <filler> 00 header.
pub fn unpad(block: []const u8) ![]const u8 {
    const zero = std.mem.findScalarPos(u8, block, 2, 0) orelse return error.BadPadding;
    return block[zero + 1 ..];
}

pub fn run(a: Allocator, seed: u32, prime_bits: usize, message: []const u8) !lib.Solution {
    var rng = lib.Rng.init(seed);
    const key = try bm.rsaKeygen(a, &rng, prime_bits);
    const n, const e = .{ key.n, key.e };
    const size = (bm.bitLength(n) + 7) / 8;
    const padded = try pkcs1Pad(a, &rng, message, size);
    const c = try bm.powMod(a, try bm.fromBytes(a, padded), e, n);

    var oracle = try Oracle.init(a, key);
    const result = try attack(a, n, e, c, &oracle);
    const block = try bm.toBytesPadded(a, result.m, size);
    const text = try unpad(block);
    var max_intervals: usize = 0;
    for (result.steps) |step| max_intervals = @max(max_intervals, step.intervals);
    return .{ .answer = text, .data = try json.from(a, .{
        .modulus_bits = bm.bitLength(n),
        .padded = try lib.hex(a, padded),
        .steps = result.steps,
        .rounds = result.steps.len,
        .queries = oracle.calls,
        .max_intervals = max_intervals,
        .recovered_block = try lib.hex(a, block),
        .message = text,
        .correct = std.mem.eql(u8, block, padded),
    }) };
}
