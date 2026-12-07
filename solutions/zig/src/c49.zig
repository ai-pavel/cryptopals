//! Challenge 49 — CBC-MAC Message Forgery.
//!
//! CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
//! 1. letting the sender choose the IV — it gives full control over the first message block;
//! 2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
const std = @import("std");
const json = @import("json.zig");
const lib = @import("lib.zig");

fn cbcMac(a: lib.Allocator, key: []const u8, message: []const u8, iv: []const u8) ![]const u8 {
    const out = try lib.cbcEncrypt(a, key, iv, try lib.pkcs7Pad(a, message, 16));
    return out[out.len - 16 ..];
}

const Transfer = struct { from: []const u8, to: []const u8, amount: i64 };

/// Python's str.isalnum for one latin-1 character: ASCII letters and digits, the latin-1 letters
/// and the numeric signs ² ³ ¹ ¼ ½ ¾.
fn isAlnum(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == 0xAA or c == 0xB5 or c == 0xBA or
        c == 0xB2 or c == 0xB3 or c == 0xB9 or (c >= 0xBC and c <= 0xBE) or
        (c >= 0xC0 and c != 0xD7 and c != 0xF7);
}

fn allOf(text: []const u8, comptime pred: fn (u8) bool) bool {
    for (text) |c| if (!pred(c)) return false;
    return text.len > 0;
}

/// Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped.
fn parseTransfers(a: lib.Allocator, message: []const u8) ![]const Transfer {
    const first = message[0 .. std.mem.findScalar(u8, message, '&') orelse message.len];
    const sender = try lib.latin1(a, if (std.mem.startsWith(u8, first, "from=")) first[5..] else first);
    const list = message[(std.mem.find(u8, message, "tx_list=") orelse return error.NoList) + 8 ..];
    var out: std.ArrayList(Transfer) = .empty;
    var entries = std.mem.splitScalar(u8, list, ';');
    while (entries.next()) |entry| {
        const colon = std.mem.findScalar(u8, entry, ':') orelse entry.len;
        const to = entry[0..colon];
        const amount = entry[@min(colon + 1, entry.len)..];
        if (allOf(to, isAlnum) and allOf(amount, std.ascii.isDigit)) {
            try out.append(a, .{ .from = sender, .to = try lib.latin1(a, to), .amount = try std.fmt.parseInt(i64, amount, 10) });
        }
    }
    return out.items;
}

pub fn solve(a: lib.Allocator, _: lib.Io) anyerror!lib.Solution {
    var key_rng = lib.Rng.init(49);
    const key = try key_rng.bytes(a, 16);
    var rng = lib.Rng.init(4949);

    // --- Protocol 1: message || IV || MAC, the client picks the IV.
    // The attacker can get this signed, because it only moves the attacker's own money.
    const mine = "from=mally&to=mally&amount=1000000";
    const iv = try rng.bytes(a, 16);
    const mac = try cbcMac(a, key, mine, iv);
    // Change the first block and compensate in the IV: block0 XOR IV stays the same.
    const forged = "from=alice&to=mally&amount=1000000";
    const forged_iv = try lib.xor(a, iv, try lib.xor(a, mine[0..16], forged[0..16]));
    const accepted1 = std.mem.eql(u8, try cbcMac(a, key, forged, forged_iv), mac);

    // --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
    const zero = try lib.zeros(a, 16);
    const captured = "from=alice&tx_list=bob:10;carol:25";
    const captured_mac = try cbcMac(a, key, captured, zero);
    // A second message the attacker can get signed for its own account.
    const extra = "from=mally&tx_list=mally:1;mally:1000000";
    const extra_mac = try cbcMac(a, key, extra, zero);
    // Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
    const forged2 = try std.mem.concat(a, u8, &.{ try lib.pkcs7Pad(a, captured, 16), try lib.xor(a, extra[0..16], captured_mac), extra[16..] });
    const accepted2 = std.mem.eql(u8, try cbcMac(a, key, forged2, zero), extra_mac);
    const transfers = try parseTransfers(a, forged2);

    var stolen: i64 = if (accepted1) 1000000 else 0;
    for (transfers) |t| {
        if (std.mem.eql(u8, t.from, "alice") and std.mem.eql(u8, t.to, "mally")) stolen += t.amount;
    }
    return .{ .answer = try std.fmt.allocPrint(a, "{d}", .{stolen}), .data = try json.from(a, .{
        .controlled_iv = .{
            .signed = mine,
            .iv = try lib.hex(a, iv),
            .mac = try lib.hex(a, mac),
            .forged = forged,
            .forged_iv = try lib.hex(a, forged_iv),
            .accepted = accepted1,
        },
        .length_extension = .{
            .captured = captured,
            .captured_mac = try lib.hex(a, captured_mac),
            .extra = extra,
            .extra_mac = try lib.hex(a, extra_mac),
            .forged_blocks = try lib.hexBlocks(a, forged2),
            .forged_mac = try lib.hex(a, extra_mac),
            .accepted = accepted2,
            .transfers = transfers,
        },
        .stolen = stolen,
    }) };
}
