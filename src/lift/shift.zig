const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const alu = @import("alu.zig");
const flags = @import("flags.zig");
const Val = ir.Val;

/// Shift and rotate lowering (LIFT-01, plan 04-06 task 1). `x86.zig` reads the operand and the
/// count and writes the result; this file owns the arithmetic and every flag formula.
///
/// The count is masked to 5 bits first (research Pitfall 3). Every LLVM shift here runs in i64 on
/// a count of 0..63, so no shift is ever poison, and a result wider than the operand is truncated
/// rather than shifted in the operand's own width. A masked count of zero leaves the destination
/// and every flag unchanged: each result is chosen with `select` against the old value.
pub const Op = enum { shl, shr, sar, rol, ror, rcl, rcr };

/// The operation a mnemonic names, or null. `sal` is the same operation as `shl`.
pub fn opOf(mnem: []const u8) ?Op {
    const names = [_]struct { n: []const u8, op: Op }{
        .{ .n = "shl", .op = .shl },
        .{ .n = "sal", .op = .shl },
        .{ .n = "shr", .op = .shr },
        .{ .n = "sar", .op = .sar },
        .{ .n = "rol", .op = .rol },
        .{ .n = "ror", .op = .ror },
        .{ .n = "rcl", .op = .rcl },
        .{ .n = "rcr", .op = .rcr },
    };
    for (names) |e| {
        if (std.mem.eql(u8, e.n, mnem)) return e.op;
    }
    return null;
}

/// Declarations of the funnel-shift intrinsics the rotates call, for each width. The module always
/// carries the whole set, as `alu.emitDeclares` does.
pub fn emitDeclares(w: *ir.Writer) !void {
    for ([_]u8{ 8, 16, 32 }) |width| {
        const t = alu.intTy(width);
        try w.line("declare {s} @llvm.fshl.{s}({s}, {s}, {s})", .{ t, t, t, t, t });
        try w.line("declare {s} @llvm.fshr.{s}({s}, {s}, {s})", .{ t, t, t, t, t });
    }
}

/// The flags before the instruction, loaded once before any of them is stored.
const Old = struct { cf: Val, pf: Val, af: Val, zf: Val, sf: Val, of: Val };

fn loadOld(w: *ir.Writer) !Old {
    return .{
        .cf = try flags.load(w, .cf),
        .pf = try flags.load(w, .pf),
        .af = try flags.load(w, .af),
        .zf = try flags.load(w, .zf),
        .sf = try flags.load(w, .sf),
        .of = try flags.load(w, .of),
    };
}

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

/// `select i1 cond, <ty> when_true, <ty> when_false`.
fn sel(w: *ir.Writer, ty: []const u8, cond: Val, when_true: Val, when_false: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = select i1 {f}, {s} {f}, {s} {f}", .{ t, cond, ty, when_true, ty, when_false });
    return .{ .tmp = t };
}

/// True when `v` is negative at width `ty` (its sign bit).
fn sign(w: *ir.Writer, ty: []const u8, v: Val) !Val {
    return cmp(w, "slt", ty, v, .{ .konst = 0 });
}

/// True when `v AND mask` is nonzero.
fn bitSet(w: *ir.Writer, ty: []const u8, v: Val, mask: i64) !Val {
    const m = try bin(w, "and", ty, v, .{ .konst = mask });
    return cmp(w, "ne", ty, m, .{ .konst = 0 });
}

/// True when the low byte of `value` has an even number of one bits (PF is set).
fn parityEven(w: *ir.Writer, width: u8, value: Val) !Val {
    const low: Val = if (width == 8) value else try cast(w, "trunc", alu.intTy(width), value, "i8");
    const cnt = w.tmp();
    try w.line("  %t{d} = call i8 @llvm.ctpop.i8(i8 {f})", .{ cnt, low });
    const par = try bin(w, "and", "i8", .{ .tmp = cnt }, .{ .konst = 1 });
    return cmp(w, "eq", "i8", par, .{ .konst = 0 });
}

/// Lower `op` at `width` bits. `x` is the destination's current value and `count` is an i32 that
/// holds the raw count (the cl register or the immediate, zero-extended). Returns the value to
/// write back: `x` itself when the masked count is zero. Flags are stored here.
pub fn lower(w: *ir.Writer, op: Op, width: u8, x: Val, count: Val) !Val {
    const ty = alu.intTy(width);
    // Pitfall 3: the count is masked to 5 bits before anything else reads it.
    const cm = try bin(w, "and", "i32", count, .{ .konst = 31 });
    const is_zero = try cmp(w, "eq", "i32", cm, .{ .konst = 0 });
    const old = try loadOld(w);
    return switch (op) {
        .shl, .shr, .sar => shiftLike(w, op, width, ty, x, cm, is_zero, old),
        .rol, .ror => rotate(w, op, width, ty, x, cm, is_zero, old),
        .rcl, .rcr => rotateCarry(w, op, width, ty, x, cm, is_zero, old),
    };
}

/// shl, shr and sar. The 64-bit shift is defined for every count 0..31, and a count above the
/// width leaves zeros (shl and shr) or the sign (sar) through the truncation. CF is the last bit
/// shifted out, read from the 64-bit value. OF is the count-one formula; for counts of two or more
/// Intel leaves it undefined, and the corpus mask ignores it. AF is written as 0 for the same reason.
fn shiftLike(w: *ir.Writer, op: Op, width: u8, ty: []const u8, x: Val, cm: Val, is_zero: Val, old: Old) !Val {
    const x64 = try cast(w, if (op == .sar) "sext" else "zext", ty, x, "i64");
    const c64 = try cast(w, "zext", "i32", cm, "i64");
    // count - 1 kept in 0..63: only used for CF on a non-zero count, so a zero count reads a defined bit.
    const cm1 = try bin(w, "and", "i64", try bin(w, "sub", "i64", c64, .{ .konst = 1 }), .{ .konst = 63 });
    const t64 = switch (op) {
        .shl => try bin(w, "shl", "i64", x64, c64),
        .shr => try bin(w, "lshr", "i64", x64, c64),
        else => try bin(w, "ashr", "i64", x64, c64),
    };
    const value = try cast(w, "trunc", "i64", t64, ty);
    const cf: Val = switch (op) {
        .shl => try cast(w, "trunc", "i64", try bin(w, "lshr", "i64", t64, .{ .konst = width }), "i1"),
        else => try cast(w, "trunc", "i64", try bin(w, "lshr", "i64", x64, cm1), "i1"),
    };
    const msb = try sign(w, ty, value);
    const of: Val = switch (op) {
        .shl => try bin(w, "xor", "i1", msb, cf),
        .shr => try sign(w, ty, x),
        else => .{ .konst = 0 },
    };
    const zf = try cmp(w, "eq", ty, value, .{ .konst = 0 });
    const pf = try parityEven(w, width, value);
    const af: Val = .{ .konst = 0 };
    try flags.store(w, .cf, try sel(w, "i1", is_zero, old.cf, cf));
    try flags.store(w, .pf, try sel(w, "i1", is_zero, old.pf, pf));
    try flags.store(w, .af, try sel(w, "i1", is_zero, old.af, af));
    try flags.store(w, .zf, try sel(w, "i1", is_zero, old.zf, zf));
    try flags.store(w, .sf, try sel(w, "i1", is_zero, old.sf, msb));
    try flags.store(w, .of, try sel(w, "i1", is_zero, old.of, of));
    return sel(w, ty, is_zero, x, value);
}

/// rol and ror. The count is reduced modulo the width with `and`, which is the rotate's own
/// definition. CF and OF are set (Intel: CF is set from the result even when the reduced count is
/// zero); SF, ZF, PF and AF are not written. OF is the count-one formula. A masked count of zero
/// keeps CF and OF.
fn rotate(w: *ir.Writer, op: Op, width: u8, ty: []const u8, x: Val, cm: Val, is_zero: Val, old: Old) !Val {
    const amt32 = try bin(w, "and", "i32", cm, .{ .konst = width - 1 });
    const amt: Val = if (width == 32) amt32 else try cast(w, "trunc", "i32", amt32, ty);
    const intr: []const u8 = if (op == .rol) "fshl" else "fshr";
    const r = w.tmp();
    try w.line("  %t{d} = call {s} @llvm.{s}.{s}({s} {f}, {s} {f}, {s} {f})", .{ r, ty, intr, ty, ty, x, ty, x, ty, amt });
    const res: Val = .{ .tmp = r };
    const msb = try sign(w, ty, res);
    const cf: Val = if (op == .rol) try bitSet(w, ty, res, 1) else msb;
    const of: Val = if (op == .rol)
        try bin(w, "xor", "i1", msb, cf)
    else
        try bin(w, "xor", "i1", msb, try bitSet(w, ty, res, @as(i64, 1) << @intCast(width - 2)));
    try flags.store(w, .cf, try sel(w, "i1", is_zero, old.cf, cf));
    try flags.store(w, .of, try sel(w, "i1", is_zero, old.of, of));
    return sel(w, ty, is_zero, x, res);
}

/// rcl and rcr. The width+1 bit value {CF, destination} is rotated by n = count mod (width+1), in
/// i64 with a mask, so no step is a loop and no shift is over-wide: the left and right parts each
/// shift by 0..width+1 and the mask keeps the low width+1 bits. The new CF is the top bit of the
/// rotated value. OF is the count-one formula: rcl XORs the new CF with the MSB, rcr XORs the two
/// top bits of the result. A masked count of zero keeps CF and OF, and the destination.
fn rotateCarry(w: *ir.Writer, op: Op, width: u8, ty: []const u8, x: Val, cm: Val, is_zero: Val, old: Old) !Val {
    const c64 = try cast(w, "zext", "i32", cm, "i64");
    const n = try bin(w, "urem", "i64", c64, .{ .konst = width + 1 });
    const back = try bin(w, "sub", "i64", .{ .konst = width + 1 }, n);
    const cf_hi = try bin(w, "shl", "i64", try cast(w, "zext", "i1", old.cf, "i64"), .{ .konst = width });
    const v = try bin(w, "or", "i64", cf_hi, try cast(w, "zext", ty, x, "i64"));
    const mask: i64 = (@as(i64, 1) << @intCast(width + 1)) - 1;
    const rot = if (op == .rcl)
        try bin(w, "or", "i64", try bin(w, "shl", "i64", v, n), try bin(w, "lshr", "i64", v, back))
    else
        try bin(w, "or", "i64", try bin(w, "lshr", "i64", v, n), try bin(w, "shl", "i64", v, back));
    const vp = try bin(w, "and", "i64", rot, .{ .konst = mask });
    const value = try cast(w, "trunc", "i64", vp, ty);
    const cf = try cast(w, "trunc", "i64", try bin(w, "lshr", "i64", vp, .{ .konst = width }), "i1");
    const msb = try sign(w, ty, value);
    const of: Val = if (op == .rcl)
        try bin(w, "xor", "i1", msb, cf)
    else
        try bin(w, "xor", "i1", msb, try bitSet(w, ty, value, @as(i64, 1) << @intCast(width - 2)));
    try flags.store(w, .cf, try sel(w, "i1", is_zero, old.cf, cf));
    try flags.store(w, .of, try sel(w, "i1", is_zero, old.of, of));
    return sel(w, ty, is_zero, x, value);
}

test "shift masks the count to 5 bits before any shift and writes no poison keyword" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    const r = try lower(&w, .shl, 8, .{ .tmp = 100 }, .{ .konst = 9 });
    _ = r;
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "and i32 9, 31") != null);
    for ([_][]const u8{ "nsw", "nuw", "exact", "inbounds" }) |bad| {
        try testing.expect(std.mem.indexOf(u8, t, bad) == null);
    }
}

test "shift zero count keeps the destination and every flag through select" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try lower(&w, .sar, 32, .{ .tmp = 1 }, .{ .tmp = 2 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "icmp eq i32") != null);
    // Six flag stores and the result, each chosen against the old value: seven selects on an i1 condition.
    try testing.expectEqual(@as(usize, 7), std.mem.count(u8, t, "select i1 "));
}

test "rotates use the funnel-shift intrinsics and rcl and rcr use no loop" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try lower(&w, .rol, 16, .{ .tmp = 1 }, .{ .konst = 1 });
    _ = try lower(&w, .ror, 8, .{ .tmp = 2 }, .{ .konst = 1 });
    _ = try lower(&w, .rcl, 32, .{ .tmp = 3 }, .{ .konst = 1 });
    _ = try lower(&w, .rcr, 8, .{ .tmp = 4 }, .{ .konst = 1 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "@llvm.fshl.i16(") != null);
    try testing.expect(std.mem.indexOf(u8, t, "@llvm.fshr.i8(") != null);
    try testing.expect(std.mem.indexOf(u8, t, "urem i64") != null);
    try testing.expect(std.mem.indexOf(u8, t, "phi") == null);
}

test "shift declares the funnel-shift intrinsics for every width" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitDeclares(&w);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "declare i8 @llvm.fshl.i8(i8, i8, i8)\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "declare i32 @llvm.fshr.i32(i32, i32, i32)\n") != null);
}

test "opOf names every shift and rotate, and sal is shl" {
    try testing.expectEqual(Op.shl, opOf("sal").?);
    try testing.expectEqual(Op.shl, opOf("shl").?);
    try testing.expectEqual(Op.rcr, opOf("rcr").?);
    try testing.expect(opOf("shld") == null);
}
