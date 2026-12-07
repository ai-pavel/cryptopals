//! Challenge 17 — The CBC padding oracle.
//!
//! The server only says whether the padding of a decrypted message is valid. That single bit is
//! enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

/// The server side: it alone knows the key.
const Server = struct {
    rng: lib.Rng,
    key: []const u8,

    fn init(a: lib.Allocator) !Server {
        var rng = lib.Rng.init(17);
        const key = try rng.bytes(a, 16);
        return .{ .rng = rng, .key = key };
    }

    const Sealed = struct { iv: []const u8, ct: []const u8, pick: u32 };

    /// Encrypts one of the lines at random.
    fn encryptOne(self: *Server, a: lib.Allocator, io: lib.Io) !Sealed {
        const lines = try lib.readBase64Lines(a, io, "data/17.txt");
        const pick = self.rng.randint(0, @intCast(lines.len - 1));
        const iv = try self.rng.bytes(a, 16);
        return .{ .iv = iv, .ct = try lib.cbcEncrypt(a, self.key, iv, try lib.pkcs7Pad(a, lines[pick], 16)), .pick = pick };
    }

    /// The oracle: everything the attacker ever learns.
    fn paddingOk(self: Server, a: lib.Allocator, iv: []const u8, ct: []const u8) !bool {
        _ = lib.pkcs7Unpad(try lib.cbcDecrypt(a, self.key, iv, ct)) catch return false;
        return true;
    }
};

const Step = struct { block: usize, pos: usize, pad: u8, guess: u8, tries: usize, inter: u8, prev: u8, byte: u8 };

pub fn solve(a: lib.Allocator, io: lib.Io) anyerror!lib.Solution {
    var server = try Server.init(a);
    const sealed = try server.encryptOne(a, io);
    const chain = try std.mem.concat(a, []const u8, &.{ &.{sealed.iv}, try lib.blocks(a, sealed.ct) });
    var steps: std.ArrayList(Step) = .empty;
    const padded = try a.alloc(u8, sealed.ct.len);
    var queries: usize = 0;

    for (1..chain.len) |b| {
        const prev = chain[b - 1];
        const target = chain[b];
        var inter: lib.Block = @splat(0); // AES^-1(target): what the cipher outputs before the CBC XOR
        var pos: usize = 16;
        while (pos > 0) {
            pos -= 1;
            const pad: u8 = @intCast(16 - pos);
            // Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
            var forged: lib.Block = @splat(0);
            for (pos + 1..16) |j| forged[j] = inter[j] ^ pad;
            var tries: usize = 0;
            const guess: u8 = for (0..256) |g| {
                forged[pos] = @intCast(g);
                tries += 1;
                if (!try server.paddingOk(a, &forged, target)) continue;
                if (pos == 15) {
                    // "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
                    forged[14] ^= 0xFF;
                    tries += 1;
                    const still_ok = try server.paddingOk(a, &forged, target);
                    forged[14] ^= 0xFF;
                    if (!still_ok) continue;
                }
                break forged[pos];
            } else return error.NoValidPadding;
            queries += tries;
            inter[pos] = guess ^ pad;
            try steps.append(a, .{
                .block = b - 1,
                .pos = pos,
                .pad = pad,
                .guess = guess,
                .tries = tries,
                .inter = inter[pos],
                .prev = prev[pos],
                .byte = inter[pos] ^ prev[pos],
            });
        }
        for (padded[(b - 1) * 16 ..][0..16], inter, prev[0..16]) |*p, i, c| p.* = i ^ c;
    }

    const text = try lib.pkcs7Unpad(padded);
    return .{ .answer = text, .data = try json.from(a, .{
        .picked = sealed.pick,
        .iv = try lib.hex(a, sealed.iv),
        .blocks = try lib.hexBlocks(a, sealed.ct),
        .steps = steps.items,
        .queries = queries,
        .padded = try lib.hex(a, padded),
        .plaintext = text,
    }) };
}
