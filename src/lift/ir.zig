const std = @import("std");
const testing = std.testing;
const callee = @import("callee.zig");
const setjmp = @import("setjmp.zig");

/// Deterministic textual LLVM IR writer (LIFT-01). Output is built in memory and
/// written by the caller only after the whole lift succeeds.
///
/// Rules this writer enforces (threat T-04-01):
/// - it never emits a `target triple` or `target datalayout` line; `zig cc -target`
///   sets the triple;
/// - temporaries are named `%tN` from a per-function counter, so the order of
///   output never depends on a hash map;
/// - comments take only fixed tokens and numbers, sanitised by `comment`.
pub const Writer = struct {
    buf: std.Io.Writer.Allocating,
    next_tmp: u32 = 0,
    /// How this module names the callees of calls, tail jumps and declares (plan 06-05).
    callees: callee.Namer = .{},
    /// The function being emitted has an x87 compare, so its entry block declares `%x87_cc`.
    x87_cc: bool = false,
    /// The guest's setjmp pair (config `[setjmp]`) and the landing pads of the function being emitted.
    sj: setjmp.State = .{},

    pub fn init(gpa: std.mem.Allocator) Writer {
        return .{ .buf = std.Io.Writer.Allocating.init(gpa) };
    }

    pub fn deinit(self: *Writer) void {
        self.buf.deinit();
    }

    /// Everything written so far.
    pub fn text(self: *Writer) []const u8 {
        return self.buf.written();
    }

    /// Write a complete line from a format string. Callers pass only fixed text and
    /// numbers, never decoder output.
    pub fn line(self: *Writer, comptime fmt: []const u8, args: anytype) !void {
        try self.buf.writer.print(fmt ++ "\n", args);
    }

    /// Start a new numbered temporary and return its number. Use as `%t{d}`.
    pub fn tmp(self: *Writer) u32 {
        const n = self.next_tmp;
        self.next_tmp += 1;
        return n;
    }

    /// Append text that another writer produced, as is. Used to commit one function's text after it
    /// emitted without a refusal.
    pub fn append(self: *Writer, bytes: []const u8) !void {
        try self.buf.writer.writeAll(bytes);
    }

    /// Write a module-level constant `@<name> = private unnamed_addr constant [N x i8] c"..."` with a
    /// trailing NUL. Printable ASCII other than `"` and `\` is written as is; every other byte as `\XX`.
    /// Callers pass fixed reason strings only (plan 06-03 trap reasons).
    pub fn cStringConst(self: *Writer, name: []const u8, bytes: []const u8) !void {
        try self.buf.writer.print("@{s} = private unnamed_addr constant [{d} x i8] c\"", .{ name, bytes.len + 1 });
        for (bytes) |b| {
            if (b >= 0x20 and b < 0x7F and b != '"' and b != '\\') {
                try self.buf.writer.writeByte(b);
            } else {
                try self.buf.writer.print("\\{X:0>2}", .{b});
            }
        }
        try self.buf.writer.writeAll("\\00\"\n");
    }

    /// Write `; <token>` with every byte outside printable ASCII or outside the
    /// allow set replaced by `?`, so a comment can never break the IR line structure.
    pub fn comment(self: *Writer, token: []const u8) !void {
        try self.buf.writer.writeAll("  ; ");
        for (token) |c| {
            const ok = std.ascii.isAlphanumeric(c) or switch (c) {
                ' ', '_', '.', ':', '=', ',', '(', ')', '-', '+' => true,
                else => false,
            };
            try self.buf.writer.writeByte(if (ok) c else '?');
        }
        try self.buf.writer.writeByte('\n');
    }
};

/// An IR operand: a numbered temporary (printed `%tN`) or an integer constant (printed in
/// decimal, which LLVM accepts for every integer width when the value fits that width).
pub const Val = union(enum) {
    tmp: u32,
    konst: i64,

    pub fn format(self: Val, w: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .tmp => |n| try w.print("%t{d}", .{n}),
            .konst => |k| try w.print("{d}", .{k}),
        }
    }
};

/// Upper-case eight-digit hex of a VA, as used in `sub_XXXXXXXX` and `b_XXXXXXXX`.
pub fn va8(buf: *[8]u8, va: u32) []const u8 {
    return std.fmt.bufPrint(buf, "{X:0>8}", .{va}) catch unreachable;
}

test "writer emits named temporaries and sanitised comments" {
    var w = Writer.init(testing.allocator);
    defer w.deinit();
    try testing.expectEqual(@as(u32, 0), w.tmp());
    try testing.expectEqual(@as(u32, 1), w.tmp());
    try w.line("  %t{d} = add i32 1, 2", .{7});
    try w.comment("mov eax, imm32 at 0x00401000");
    try w.comment("evil\n; target triple = \"x\"\r");
    try testing.expectEqualStrings(
        "  %t7 = add i32 1, 2\n" ++
            "  ; mov eax, imm32 at 0x00401000\n" ++
            "  ; evil?? target triple = ?x??\n",
        w.text(),
    );
}

test "va8 is eight upper-case hex digits" {
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("0047694C", va8(&buf, 0x0047694C));
    try testing.expectEqualStrings("00401000", va8(&buf, 0x00401000));
}
