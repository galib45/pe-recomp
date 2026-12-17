//! Deterministic `key=value` manifest (RT-01). The caller gives the keys in the order they
//! must appear. The writer reads no clock and no environment variable, and it never writes
//! a path, so the same input and options always give the same bytes.

const std = @import("std");
const testing = std.testing;

pub const Field = struct {
    key: []const u8,
    value: []const u8,
};

/// Write each field as `key=value\n`, in the order given.
pub fn write(w: *std.Io.Writer, fields: []const Field) std.Io.Writer.Error!void {
    for (fields) |f| {
        try w.print("{s}={s}\n", .{ f.key, f.value });
    }
}

/// `0x` followed by exactly eight lower-case hex digits. `buf` must outlive the result.
pub fn hex32(buf: *[10]u8, v: u32) []const u8 {
    return std.fmt.bufPrint(buf, "0x{x:0>8}", .{v}) catch unreachable;
}

test "manifest writes its fields in the given order with a trailing newline" {
    const fields = [_]Field{
        .{ .key = "manifest_version", .value = "1" },
        .{ .key = "tool", .value = "pe-recomp" },
        .{ .key = "delta", .value = "0x0fc00000" },
    };
    var out = std.Io.Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    try write(&out.writer, &fields);
    try testing.expectEqualStrings(
        "manifest_version=1\ntool=pe-recomp\ndelta=0x0fc00000\n",
        out.written(),
    );
}

test "hex32 prints 0x and exactly eight lower-case digits" {
    var buf: [10]u8 = undefined;
    try testing.expectEqualStrings("0x10000000", hex32(&buf, 0x10000000));
    try testing.expectEqualStrings("0x00400000", hex32(&buf, 0x00400000));
    try testing.expectEqualStrings("0x0fc00000", hex32(&buf, 0x0FC00000));
    try testing.expectEqualStrings("0xffffffff", hex32(&buf, 0xFFFFFFFF));
}
