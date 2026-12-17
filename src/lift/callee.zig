//! Callee names (Phase 6, plan 06-05). A direct call, a tail jump and a declare name their callee
//! `sub_<VA8>`. A wrapped function (config `[wrap] functions`) is called as `__wrap_sub_<VA8>` by every
//! unit that does not define it, so a host can redirect those calls (the renderer writers). The unit
//! that defines the function keeps `sub_<VA8>`, so a call inside that unit is not redirected. This is
//! the rule of the old build's compile-time renames (thotd build.zig:144-146).

const std = @import("std");
const testing = std.testing;

/// The names one module uses for its callees.
pub const Namer = struct {
    /// Wrapped function starts, sorted ascending and unique: `wrap.functions` shifted to the emitted
    /// coordinates. Empty in function mode and when the config has no wrap list.
    wrapped: []const u32 = &.{},
    /// The function starts this module defines. A wrapped start defined here keeps `sub_`.
    defined: []const u32 = &.{},

    /// True when a call to `va` in this module names `__wrap_sub_<VA8>`.
    pub fn isWrapped(self: Namer, va: u32) bool {
        return std.mem.indexOfScalar(u32, self.wrapped, va) != null and
            std.mem.indexOfScalar(u32, self.defined, va) == null;
    }

    /// The symbol a call to `va` names in this module, without the `@`, written into `buf`.
    /// `buf` holds the longest name: `__wrap_sub_` and eight hex digits.
    pub fn symbol(self: Namer, buf: *[32]u8, va: u32) []const u8 {
        const prefix: []const u8 = if (self.isWrapped(va)) "__wrap_" else "";
        return std.fmt.bufPrint(buf, "{s}sub_{X:0>8}", .{ prefix, va }) catch unreachable;
    }
};

test "callee: a wrapped start that this module does not define is __wrap_, the rest keep sub_" {
    var buf: [32]u8 = undefined;
    const wrapped = [_]u32{0x00402000};
    const outside: Namer = .{ .wrapped = &wrapped, .defined = &.{0x00401000} };
    try testing.expectEqualStrings("__wrap_sub_00402000", outside.symbol(&buf, 0x00402000));
    try testing.expectEqualStrings("sub_00401000", outside.symbol(&buf, 0x00401000));
    try testing.expectEqualStrings("sub_00403000", outside.symbol(&buf, 0x00403000));
}

test "callee: a wrapped start defined in this module keeps sub_ for its own calls" {
    var buf: [32]u8 = undefined;
    const wrapped = [_]u32{0x00402000};
    const inside: Namer = .{ .wrapped = &wrapped, .defined = &.{ 0x00401000, 0x00402000 } };
    try testing.expectEqualStrings("sub_00402000", inside.symbol(&buf, 0x00402000));
    try testing.expect(!inside.isWrapped(0x00402000));
}

test "callee: an empty wrap list names every callee sub_, as before plan 06-05" {
    var buf: [32]u8 = undefined;
    const plain: Namer = .{};
    try testing.expectEqualStrings("sub_00402000", plain.symbol(&buf, 0x00402000));
}
