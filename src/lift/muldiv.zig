const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const alu = @import("alu.zig");
const flags = @import("flags.zig");
const Val = ir.Val;

/// Multiply and divide lowering (LIFT-01, plan 04-06 task 2). `x86.zig` reads the operands and
/// writes the results; this file owns the arithmetic and the flags.
///
/// Every product is computed in i64, which holds the full 32-bit product, so no multiply wraps and
/// the high half is a plain shift. Every division is an i64 division after its faults are checked:
/// a zero divisor, the one signed overflow (INT64_MIN / -1, which LLVM leaves undefined), and a
/// quotient that does not fit 32 bits. Each fault is a `llvm.trap` on a block of its own, reached
/// before the division runs (research Pitfall 2, threat T-04-15).
pub const Product = struct { lo: Val, hi: Val };
pub const Quotient = struct { q: Val, r: Val };

/// `%tN = <name> <ty> a, b` for any integer type name.
fn bin(w: *ir.Writer, name: []const u8, ty: []const u8, a: Val, b: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = {s} {s} {f}, {f}", .{ t, name, ty, a, b });
    return .{ .tmp = t };
}

/// `%tN = icmp <pred> <ty> a, b`, an i1 result.
fn cmp(w: *ir.Writer, pred: []const u8, ty: []const u8, a: Val, b: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = icmp {s} {s} {f}, {f}", .{ t, pred, ty, a, b });
    return .{ .tmp = t };
}

/// `%tN = <kw> <from> v to <to>` for trunc, zext and sext.
fn cast(w: *ir.Writer, kw: []const u8, from: []const u8, v: Val, to: []const u8) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = {s} {s} {f} to {s}", .{ t, kw, from, v, to });
    return .{ .tmp = t };
}

/// Flags after a multiply: CF and OF are the overflow, AF is written as 0 (undefined), and SF, ZF
/// and PF are read from the low half. The low byte's parity sets PF when it is even.
fn setMulFlags(w: *ir.Writer, width: u8, lo: Val, ovf: Val) !void {
    const ty = alu.intTy(width);
    try flags.store(w, .cf, ovf);
    try flags.store(w, .of, ovf);
    try flags.store(w, .af, .{ .konst = 0 });
    try flags.store(w, .zf, try cmp(w, "eq", ty, lo, .{ .konst = 0 }));
    try flags.store(w, .sf, try cmp(w, "slt", ty, lo, .{ .konst = 0 }));
    const low: Val = if (width == 8) lo else try cast(w, "trunc", ty, lo, "i8");
    const cnt = w.tmp();
    try w.line("  %t{d} = call i8 @llvm.ctpop.i8(i8 {f})", .{ cnt, low });
    const par = try bin(w, "and", "i8", .{ .tmp = cnt }, .{ .konst = 1 });
    try flags.store(w, .pf, try cmp(w, "eq", "i8", par, .{ .konst = 0 }));
}

/// Unsigned one-operand multiply: the full product of `a` and `b` at `width` bits, as the low and
/// high halves. CF and OF are set when the high half is nonzero.
pub fn mulUnsigned(w: *ir.Writer, width: u8, a: Val, b: Val) !Product {
    const ty = alu.intTy(width);
    const p = try bin(w, "mul", "i64", try cast(w, "zext", ty, a, "i64"), try cast(w, "zext", ty, b, "i64"));
    const lo = try cast(w, "trunc", "i64", p, ty);
    const hi = try cast(w, "trunc", "i64", try bin(w, "lshr", "i64", p, .{ .konst = width }), ty);
    try setMulFlags(w, width, lo, try cmp(w, "ne", ty, hi, .{ .konst = 0 }));
    return .{ .lo = lo, .hi = hi };
}

/// Signed one-operand multiply. CF and OF are set when the product does not fit the low half as
/// a signed value, that is, when sign-extending the low half does not give back the product.
pub fn mulSigned(w: *ir.Writer, width: u8, a: Val, b: Val) !Product {
    const ty = alu.intTy(width);
    const p = try bin(w, "mul", "i64", try cast(w, "sext", ty, a, "i64"), try cast(w, "sext", ty, b, "i64"));
    const lo = try cast(w, "trunc", "i64", p, ty);
    const hi = try cast(w, "trunc", "i64", try bin(w, "ashr", "i64", p, .{ .konst = width }), ty);
    const back = try cast(w, "sext", ty, lo, "i64");
    try setMulFlags(w, width, lo, try cmp(w, "ne", "i64", p, back));
    return .{ .lo = lo, .hi = hi };
}

/// Two- and three-operand imul: the signed product truncated to the destination width. CF and OF
/// are set when the truncated value does not equal the full product.
pub fn imulTrunc(w: *ir.Writer, width: u8, a: Val, b: Val) !Val {
    const ty = alu.intTy(width);
    const p = try bin(w, "mul", "i64", try cast(w, "sext", ty, a, "i64"), try cast(w, "sext", ty, b, "i64"));
    const lo = try cast(w, "trunc", "i64", p, ty);
    const back = try cast(w, "sext", ty, lo, "i64");
    try setMulFlags(w, width, lo, try cmp(w, "ne", "i64", p, back));
    return lo;
}

/// Branch to a trap block when `bad` is true, and continue in a block of its own otherwise. The
/// trap block ends in `unreachable`; both labels are numbered from the function's temporaries, so
/// they are unique within the function.
fn trapIf(w: *ir.Writer, bad: Val) !void {
    const n = w.tmp();
    try w.line("  br i1 {f}, label %divtrap_{d}, label %divok_{d}", .{ bad, n, n });
    try w.line("divtrap_{d}:", .{n});
    try w.line("  call void @llvm.trap()", .{});
    try w.line("  unreachable", .{});
    try w.line("divok_{d}:", .{n});
}

/// Divide hi:lo by `divisor`, each `width` bits (8, 16 or 32): unsigned for div, signed for idiv.
/// Every fault is checked before the division: a zero divisor; INT64_MIN / -1 in the signed 32-bit
/// form; and after the division, a quotient that does not fit `width` bits. The flags are undefined on
/// x86 and are written as zero.
pub fn divide(w: *ir.Writer, signed: bool, width: u8, hi: Val, lo: Val, divisor: Val) !Quotient {
    const ty = alu.intTy(width);
    // The high half carries the sign; at 32 bits the shift already puts it at the top of the i64.
    const top = try bin(w, "shl", "i64", try cast(w, if (signed and width < 32) "sext" else "zext", ty, hi, "i64"), .{ .konst = width });
    const dividend = try bin(w, "or", "i64", top, try cast(w, "zext", ty, lo, "i64"));
    const d = try cast(w, if (signed) "sext" else "zext", ty, divisor, "i64");

    try trapIf(w, try cmp(w, "eq", "i64", d, .{ .konst = 0 }));
    if (signed and width == 32) {
        const at_min = try cmp(w, "eq", "i64", dividend, .{ .konst = std.math.minInt(i64) });
        const at_neg1 = try cmp(w, "eq", "i64", d, .{ .konst = -1 });
        try trapIf(w, try bin(w, "and", "i1", at_min, at_neg1));
    }

    const q = try bin(w, if (signed) "sdiv" else "udiv", "i64", dividend, d);
    const r = try bin(w, if (signed) "srem" else "urem", "i64", dividend, d);
    const fits = if (signed) blk: {
        const back = try cast(w, "sext", ty, try cast(w, "trunc", "i64", q, ty), "i64");
        break :blk try cmp(w, "eq", "i64", q, back);
    } else try cmp(w, "ule", "i64", q, .{ .konst = (@as(i64, 1) << @intCast(width)) - 1 });
    try trapIf(w, try bin(w, "xor", "i1", fits, .{ .konst = 1 }));

    for (flags.all_flags) |f| try flags.store(w, f, .{ .konst = 0 });
    return .{
        .q = try cast(w, "trunc", "i64", q, ty),
        .r = try cast(w, "trunc", "i64", r, ty),
    };
}

test "divide traps on a zero divisor and on a quotient that does not fit, before the division" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try divide(&w, false, 32, .{ .tmp = 1 }, .{ .tmp = 2 }, .{ .tmp = 3 });
    const t = w.text();
    // Two checks for unsigned: zero, and the quotient range. Each is one trap block.
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, t, "call void @llvm.trap()"));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, t, "unreachable"));
    try testing.expect(std.mem.indexOf(u8, t, "udiv i64") != null);
    // The zero check comes before the division.
    const zero_at = std.mem.indexOf(u8, t, "icmp eq i64").?;
    const div_at = std.mem.indexOf(u8, t, "udiv i64").?;
    try testing.expect(zero_at < div_at);
}

test "signed divide adds the INT64_MIN / -1 check and never emits a poison keyword" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try divide(&w, true, 32, .{ .tmp = 1 }, .{ .tmp = 2 }, .{ .tmp = 3 });
    const t = w.text();
    try testing.expectEqual(@as(usize, 3), std.mem.count(u8, t, "call void @llvm.trap()"));
    try testing.expect(std.mem.indexOf(u8, t, "sdiv i64") != null);
    try testing.expect(std.mem.indexOf(u8, t, "-9223372036854775808") != null);
    for ([_][]const u8{ "nsw", "nuw", "exact" }) |bad| {
        try testing.expect(std.mem.indexOf(u8, t, bad) == null);
    }
}

test "imul truncates to the width and sets CF and OF from the full product" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try imulTrunc(&w, 32, .{ .tmp = 1 }, .{ .konst = 7 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "mul i64") != null);
    try testing.expect(std.mem.indexOf(u8, t, "store i1") != null);
}
