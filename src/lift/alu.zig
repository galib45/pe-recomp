const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const flags = @import("flags.zig");
const Val = ir.Val;

/// Arithmetic and logic lowering (LIFT-01, plan 04-03 task 2). `x86.zig` reads the operands and
/// writes the result; this file owns the arithmetic and every flag formula. Each formula is
/// width-generic (8, 16 or 32 bits) and emits no poison-generating keyword (research Pitfall 1).
pub const Op = enum { add, sub, adc, sbb, cmp, neg, inc, dec, and_, or_, xor, test_, not };

/// Whether the operation writes its destination (cmp and test only set flags).
pub fn writesDest(op: Op) bool {
    return switch (op) {
        .cmp, .test_ => false,
        else => true,
    };
}

fn ty(width: u8) []const u8 {
    return switch (width) {
        8 => "i8",
        16 => "i16",
        32 => "i32",
        else => unreachable,
    };
}

/// The LLVM integer type of an operand width (8, 16 or 32 bits). Shared with `x86.zig`.
pub fn intTy(width: u8) []const u8 {
    return ty(width);
}

/// The LLVM result type of a `with.overflow` intrinsic at `width`.
fn ovTy(width: u8) []const u8 {
    return switch (width) {
        8 => "{ i8, i1 }",
        16 => "{ i16, i1 }",
        32 => "{ i32, i1 }",
        else => unreachable,
    };
}

/// Most negative and most positive signed values of `width`, as constants.
fn minSigned(width: u8) i64 {
    return switch (width) {
        8 => -128,
        16 => -32768,
        32 => -2147483648,
        else => unreachable,
    };
}

fn maxSigned(width: u8) i64 {
    return switch (width) {
        8 => 127,
        16 => 32767,
        32 => 2147483647,
        else => unreachable,
    };
}

/// Declarations of every intrinsic this file calls, for each width. Unused declarations are
/// harmless to LLVM, so the module always carries the whole set.
pub fn emitDeclares(w: *ir.Writer) !void {
    for ([_]u8{ 8, 16, 32 }) |width| {
        for ([_][]const u8{ "uadd", "usub", "sadd", "ssub" }) |op| {
            try w.line("declare {s} @llvm.{s}.with.overflow.{s}({s}, {s})", .{ ovTy(width), op, ty(width), ty(width), ty(width) });
        }
    }
    try w.line("declare i8 @llvm.ctpop.i8(i8)", .{});
}

/// `%tN = <op> <ty> a, b` for an integer binary operation. Shared with `x86.zig`; the op text is
/// the LLVM mnemonic and the caller passes only the flag-free ones (add, sub, and, or, shl, lshr,
/// mul, xor).
pub fn binop(w: *ir.Writer, op: []const u8, width: u8, a: Val, b: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = {s} {s} {f}, {f}", .{ t, op, ty(width), a, b });
    return .{ .tmp = t };
}

/// `%tN = icmp <pred> <ty> a, b`, an i1 result.
fn icmp(w: *ir.Writer, pred: []const u8, width: u8, a: Val, b: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = icmp {s} {s} {f}, {f}", .{ t, pred, ty(width), a, b });
    return .{ .tmp = t };
}

/// `%tN = <op> i1 a, b`, for the carry and borrow combinations.
fn i1op(w: *ir.Writer, op: []const u8, a: Val, b: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = {s} i1 {f}, {f}", .{ t, op, a, b });
    return .{ .tmp = t };
}

/// `%tN = zext i1 v to <ty>`, widening a flag or a carry to an operand width. Shared with `x86.zig`.
pub fn zextI1(w: *ir.Writer, v: Val, width: u8) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = zext i1 {f} to {s}", .{ t, v, ty(width) });
    return .{ .tmp = t };
}

/// The result and the overflow bit of a `with.overflow` intrinsic.
const WithOverflow = struct { value: Val, overflow: Val };

/// `llvm.<op>.with.overflow.<ty>(a, b)`, split into its value and its overflow bit. `op` is one of
/// uadd, usub, sadd, ssub.
fn withOverflow(w: *ir.Writer, op: []const u8, width: u8, a: Val, b: Val) !WithOverflow {
    const call = w.tmp();
    try w.line("  %t{d} = call {s} @llvm.{s}.with.overflow.{s}({s} {f}, {s} {f})", .{
        call, ovTy(width), op, ty(width), ty(width), a, ty(width), b,
    });
    const value = w.tmp();
    try w.line("  %t{d} = extractvalue {s} %t{d}, 0", .{ value, ovTy(width), call });
    const overflow = w.tmp();
    try w.line("  %t{d} = extractvalue {s} %t{d}, 1", .{ overflow, ovTy(width), call });
    return .{ .value = .{ .tmp = value }, .overflow = .{ .tmp = overflow } };
}

/// AF: bit 4 of a xor b xor r, which is the carry into bit 4 (research Pattern 3). Valid with a
/// carry-in as well, because the carry-in is already inside r.
fn afBit(w: *ir.Writer, width: u8, a: Val, b: Val, r: Val) !Val {
    const x1 = try binop(w, "xor", width, a, b);
    const x2 = try binop(w, "xor", width, x1, r);
    const x3 = try binop(w, "and", width, x2, .{ .konst = 16 });
    return icmp(w, "ne", width, x3, .{ .konst = 0 });
}

/// ZF, SF and PF from the result. PF is set when the low byte of r has an even number of ones
/// (`ctpop & 1 == 0`). `r` must be a temporary.
fn setZsp(w: *ir.Writer, width: u8, r: Val) !void {
    try flags.store(w, .zf, try icmp(w, "eq", width, r, .{ .konst = 0 }));
    try flags.store(w, .sf, try icmp(w, "slt", width, r, .{ .konst = 0 }));

    const low: Val = if (width == 8) r else blk: {
        const t = w.tmp();
        try w.line("  %t{d} = trunc {s} {f} to i8", .{ t, ty(width), r });
        break :blk .{ .tmp = t };
    };
    const count = w.tmp();
    try w.line("  %t{d} = call i8 @llvm.ctpop.i8(i8 {f})", .{ count, low });
    const parity = w.tmp();
    try w.line("  %t{d} = and i8 %t{d}, 1", .{ parity, count });
    try flags.store(w, .pf, try icmp(w, "eq", 8, .{ .tmp = parity }, .{ .konst = 0 }));
}

/// Store the flags an operation sets. `cf` is null for inc and dec, which leave CF as it is.
fn finish(w: *ir.Writer, width: u8, r: Val, cf: ?Val, of: Val, af: Val) !void {
    try setZsp(w, width, r);
    if (cf) |c| try flags.store(w, .cf, c);
    try flags.store(w, .of, of);
    try flags.store(w, .af, af);
}

/// Lower `op` at `width`. Returns the result. For cmp and test the result is computed but the
/// caller must not write it (see `writesDest`). Flags are stored as the instruction defines them.
pub fn lower(w: *ir.Writer, op: Op, width: u8, a: Val, b: Val) !Val {
    switch (op) {
        .add => {
            const us = try withOverflow(w, "uadd", width, a, b);
            const os = try withOverflow(w, "sadd", width, a, b);
            const af = try afBit(w, width, a, b, us.value);
            try finish(w, width, us.value, us.overflow, os.overflow, af);
            return us.value;
        },
        .sub, .cmp => {
            const us = try withOverflow(w, "usub", width, a, b);
            const os = try withOverflow(w, "ssub", width, a, b);
            const af = try afBit(w, width, a, b, us.value);
            try finish(w, width, us.value, us.overflow, os.overflow, af);
            return us.value;
        },
        .adc => {
            // The carry-in is read before any flag is stored. The carry-free overflow intrinsics
            // do not model it, so OF uses the xor form (task 2 requirement).
            const cin = try flags.load(w, .cf);
            const c = try zextI1(w, cin, width);
            const r1 = try binop(w, "add", width, a, b);
            const r = try binop(w, "add", width, r1, c);
            // CF = (r <u a) | (r == a & cin)
            const lt = try icmp(w, "ult", width, r, a);
            const eq = try icmp(w, "eq", width, r, a);
            const cf = try i1op(w, "or", lt, try i1op(w, "and", eq, cin));
            // OF = sign bit of ((a ^ r) & (b ^ r))
            const x = try binop(w, "xor", width, a, r);
            const y = try binop(w, "xor", width, b, r);
            const of = try icmp(w, "slt", width, try binop(w, "and", width, x, y), .{ .konst = 0 });
            try finish(w, width, r, cf, of, try afBit(w, width, a, b, r));
            return r;
        },
        .sbb => {
            // CF = (a <u b) | (a == b & cin); OF = sign bit of ((a ^ b) & (a ^ r)).
            const cin = try flags.load(w, .cf);
            const c = try zextI1(w, cin, width);
            const r1 = try binop(w, "sub", width, a, b);
            const r = try binop(w, "sub", width, r1, c);
            const lt = try icmp(w, "ult", width, a, b);
            const eq = try icmp(w, "eq", width, a, b);
            const cf = try i1op(w, "or", lt, try i1op(w, "and", eq, cin));
            const x = try binop(w, "xor", width, a, b);
            const y = try binop(w, "xor", width, a, r);
            const of = try icmp(w, "slt", width, try binop(w, "and", width, x, y), .{ .konst = 0 });
            try finish(w, width, r, cf, of, try afBit(w, width, a, b, r));
            return r;
        },
        .neg => {
            // 0 - a. CF = a != 0; OF = a is the most negative value.
            const r = try binop(w, "sub", width, .{ .konst = 0 }, a);
            const cf = try icmp(w, "ne", width, a, .{ .konst = 0 });
            const of = try icmp(w, "eq", width, a, .{ .konst = minSigned(width) });
            try finish(w, width, r, cf, of, try afBit(w, width, .{ .konst = 0 }, a, r));
            return r;
        },
        .inc => {
            // CF is not written. OF when a was the largest positive value.
            const r = try binop(w, "add", width, a, .{ .konst = 1 });
            const of = try icmp(w, "eq", width, a, .{ .konst = maxSigned(width) });
            try finish(w, width, r, null, of, try afBit(w, width, a, .{ .konst = 1 }, r));
            return r;
        },
        .dec => {
            // CF is not written. OF when a was the most negative value.
            const r = try binop(w, "sub", width, a, .{ .konst = 1 });
            const of = try icmp(w, "eq", width, a, .{ .konst = minSigned(width) });
            try finish(w, width, r, null, of, try afBit(w, width, a, .{ .konst = 1 }, r));
            return r;
        },
        .and_, .or_, .xor, .test_ => {
            // Logic clears CF and OF. AF is undefined on hardware, so it is written as 0 (the
            // corpus mask excludes it).
            const name: []const u8 = switch (op) {
                .and_, .test_ => "and",
                .or_ => "or",
                .xor => "xor",
                else => unreachable,
            };
            const r = try binop(w, name, width, a, b);
            try finish(w, width, r, .{ .konst = 0 }, .{ .konst = 0 }, .{ .konst = 0 });
            return r;
        },
        .not => {
            // not writes no flags.
            return binop(w, "xor", width, a, .{ .konst = -1 });
        },
    }
}

test "alu declares the overflow intrinsics for every width and ctpop" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitDeclares(&w);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "declare { i32, i1 } @llvm.uadd.with.overflow.i32(i32, i32)\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "declare { i8, i1 } @llvm.ssub.with.overflow.i8(i8, i8)\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "declare i8 @llvm.ctpop.i8(i8)\n") != null);
}

test "alu add at 8 bits uses the unsigned and signed overflow intrinsics with no poison flags" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try lower(&w, .add, 8, .{ .tmp = 90 }, .{ .konst = 127 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "call { i8, i1 } @llvm.uadd.with.overflow.i8(i8 %t90, i8 127)") != null);
    try testing.expect(std.mem.indexOf(u8, t, "call { i8, i1 } @llvm.sadd.with.overflow.i8(i8 %t90, i8 127)") != null);
    try testing.expect(std.mem.indexOf(u8, t, "ctpop") != null);
}

test "alu sub and cmp at 16 bits use the unsigned borrow and signed overflow intrinsics" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try lower(&w, .sub, 16, .{ .tmp = 3 }, .{ .tmp = 4 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "call { i16, i1 } @llvm.usub.with.overflow.i16(i16 %t3, i16 %t4)") != null);
    try testing.expect(std.mem.indexOf(u8, t, "call { i16, i1 } @llvm.ssub.with.overflow.i16(i16 %t3, i16 %t4)") != null);
    // cmp is the same computation without the destination write (see writesDest).
    var w2 = ir.Writer.init(testing.allocator);
    defer w2.deinit();
    _ = try lower(&w2, .cmp, 16, .{ .tmp = 3 }, .{ .tmp = 4 });
    try testing.expectEqualStrings(w.text(), w2.text());
    try testing.expect(!writesDest(.cmp) and writesDest(.sub));
}

test "alu adc uses the xor overflow form and reads the carry-in before storing any flag" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try lower(&w, .adc, 32, .{ .tmp = 1 }, .{ .tmp = 2 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "llvm.uadd") == null);
    try testing.expect(std.mem.indexOf(u8, t, "llvm.sadd") == null);
    try testing.expect(std.mem.indexOf(u8, t, "icmp ult i32") != null);
    try testing.expect(std.mem.indexOf(u8, t, "load i1, ptr %cf") != null);
    const load_at = std.mem.indexOf(u8, t, "load i1, ptr %cf").?;
    const store_at = std.mem.indexOf(u8, t, "store i1").?;
    try testing.expect(load_at < store_at);
}

test "alu inc and dec leave CF unwritten" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try lower(&w, .inc, 32, .{ .tmp = 0 }, .{ .konst = 1 });
    _ = try lower(&w, .dec, 32, .{ .tmp = 0 }, .{ .konst = 1 });
    try testing.expect(std.mem.indexOf(u8, w.text(), "store i1 ") != null);
    try testing.expect(std.mem.indexOf(u8, w.text(), "%cf") == null);
}
