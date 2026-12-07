//! A minimal JSON tree for the traces: every challenge returns its `data` as a `Value`.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Value = union(enum) {
    bool: bool,
    int: i64,
    str: []const u8,
    arr: []const Value,
    obj: []const Field,

    pub const Field = struct { key: []const u8, value: Value };

    /// Called by `std.json.Stringify` to serialise the tree.
    pub fn jsonStringify(self: Value, jw: *std.json.Stringify) !void {
        switch (self) {
            .bool => |b| try jw.write(b),
            .int => |n| try jw.write(n),
            .str => |s| try jw.write(s),
            .arr => |items| {
                try jw.beginArray();
                for (items) |item| try jw.write(item);
                try jw.endArray();
            },
            .obj => |fields| {
                try jw.beginObject();
                for (fields) |field| {
                    try jw.objectField(field.key);
                    try jw.write(field.value);
                }
                try jw.endObject();
            },
        }
    }
};

/// Converts a Zig value into a JSON tree:
///   bool -> bool, any integer -> int, `[]const u8` or a string literal -> str,
///   any other slice, an array or a tuple -> arr, a struct -> obj (field names become the keys).
/// Raw bytes must be hex-encoded first: a `[]const u8` is always emitted as a string.
pub fn from(a: Allocator, v: anytype) Allocator.Error!Value {
    const T = @TypeOf(v);
    if (T == Value) return v;
    switch (@typeInfo(T)) {
        .bool => return .{ .bool = v },
        .int, .comptime_int => return .{ .int = @intCast(v) },
        .pointer => |p| switch (p.size) {
            .slice => {
                if (p.child == u8) return .{ .str = v };
                const items = try a.alloc(Value, v.len);
                for (items, v) |*item, x| item.* = try from(a, x);
                return .{ .arr = items };
            },
            // A pointer to an array, e.g. a string literal: view it as a slice.
            .one => return from(a, @as([]const std.meta.Elem(p.child), v)),
            else => {},
        },
        .array => |arr| return from(a, @as([]const arr.child, &v)),
        .@"struct" => |s| {
            if (s.is_tuple) {
                const items = try a.alloc(Value, s.field_names.len);
                inline for (s.field_names, 0..) |name, i| items[i] = try from(a, @field(v, name));
                return .{ .arr = items };
            }
            const fields = try a.alloc(Value.Field, s.field_names.len);
            inline for (s.field_names, 0..) |name, i| {
                fields[i] = .{ .key = name, .value = try from(a, @field(v, name)) };
            }
            return .{ .obj = fields };
        },
        else => {},
    }
    @compileError("cannot convert " ++ @typeName(T) ++ " to JSON");
}
