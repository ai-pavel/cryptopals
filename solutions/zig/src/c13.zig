//! Challenge 13 — ECB cut-and-paste.
//!
//! ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
//! We build a block that decrypts to "admin" + padding and paste it after "...&role=".
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

const Field = json.Value.Field;

/// Splits "k1=v1&k2=v2" into fields, in the order they appear.
fn parseKv(a: lib.Allocator, text: []const u8) ![]const Field {
    var fields: std.ArrayList(Field) = .empty;
    var pairs = std.mem.splitScalar(u8, text, '&');
    while (pairs.next()) |pair| {
        const key, const value = std.mem.cutScalar(u8, pair, '=') orelse return error.BadPair;
        try fields.append(a, .{ .key = key, .value = .{ .str = value } });
    }
    return fields.items;
}

fn profileFor(a: lib.Allocator, email: []const u8) ![]u8 {
    var clean: std.ArrayList(u8) = .empty;
    for (email) |c| {
        if (c != '&' and c != '=') try clean.append(a, c); // eat the metacharacters
    }
    return std.fmt.allocPrint(a, "email={s}&uid=10&role=user", .{clean.items});
}

const Oracle = struct {
    key: []const u8,

    fn call(self: Oracle, a: lib.Allocator, email: []const u8) ![]u8 {
        return lib.ecbEncrypt(a, self.key, try lib.pkcs7Pad(a, try profileFor(a, email), 16));
    }
};

const Step = struct {
    title: []const u8,
    email_hex: []const u8,
    plain: []const []const u8,
    cipher: []const []const u8,
    take: []const usize,
};

/// One oracle call. `plain` is what happens inside the oracle; the attacker only sees `cipher`.
fn step(a: lib.Allocator, oracle: Oracle, title: []const u8, email: []const u8, take: []const usize) !Step {
    const padded = try lib.pkcs7Pad(a, try profileFor(a, email), 16);
    return .{
        .title = title,
        .email_hex = try lib.hex(a, email),
        .plain = try lib.hexBlocks(a, padded),
        .cipher = try lib.hexBlocks(a, try oracle.call(a, email)),
        .take = take,
    };
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var rng = lib.Rng.init(13);
    const key = try rng.bytes(a, 16);
    const oracle: Oracle = .{ .key = key };

    // "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
    const email_a = "foo12@bar.com";
    // 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
    const email_b = try std.mem.concat(a, u8, &.{ "AAAAAAAAAA", try lib.pkcs7Pad(a, "admin", 16) });

    const first = try step(a, oracle, "prefix", email_a, &.{ 0, 1 });
    const second = try step(a, oracle, "admin", email_b, &.{1});
    const forged_hex = try std.mem.concat(a, u8, &.{ first.cipher[0], first.cipher[1], second.cipher[1] });
    const forged = try lib.unhex(a, forged_hex);

    const decrypted = try lib.pkcs7Unpad(try lib.ecbDecrypt(a, key, forged));
    const profile = try parseKv(a, decrypted);
    const role = for (profile) |field| {
        if (std.mem.eql(u8, field.key, "role")) break field.value.str;
    } else return error.NoRole;

    return .{ .answer = role, .data = try json.from(a, .{
        .steps = @as([]const Step, &.{ first, second }),
        .forged = try lib.hexBlocks(a, forged),
        .decrypted = decrypted,
        .profile = json.Value{ .obj = profile },
    }) };
}
