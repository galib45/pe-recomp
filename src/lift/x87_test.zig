const std = @import("std");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
const lift = @import("../lift.zig");
const ir = @import("ir.zig");
const corpus = @import("corpus.zig");
const x87 = @import("x87.zig");
const decode = @import("../x86/decode.zig");

/// One x87 fixture. The runner wraps `code` in `push ebx; push edx; push ecx; push eax` and four pops,
/// so the code sees A = ecx:eax at [esp] and B = ebx:edx at [esp+8], and what it leaves there comes back
/// in the registers that both sides print. The code must leave the x87 stack empty: the harness checks
/// g_fp_top and the oracle checks the tag word.
const Fixture = struct {
    name: []const u8,
    code: []const u8,
    constrain: ?*const fn (*[7]u32) void = null,
};

/// `op /reg` with the operand [esp + disp].
fn m(comptime op: u8, comptime reg: u8, comptime disp: u8) [4]u8 {
    return .{ op, 0x44 | reg << 3, 0x24, disp };
}

const ld_a = m(0xDD, 0, 0);
const ld_b = m(0xDD, 0, 8);
const st_a = m(0xDD, 3, 0);
const st_b = m(0xDD, 3, 8);
const cw_b = m(0xD9, 5, 8); // fldcw [esp+8]
const ab = ld_a ++ ld_b;
const both = st_a ++ st_b;

/// `n` consecutive double exponents from `lo` for the high dword `hi`. NaN and infinity stay out: NaN
/// payloads are named drift.
fn dbl(hi: u32, lo: u32, n: u32) u32 {
    return (hi & 0x800FFFFF) | (lo + ((hi >> 20) & 0x7FF) % n) << 20;
}
fn flt(v: u32) u32 {
    return (v & 0x807FFFFF) | (111 + ((v >> 23) & 31)) << 23;
}
fn cDbl(r: *[7]u32) void {
    r[1] = dbl(r[1], 1003, 40);
    r[3] = dbl(r[3], 1003, 40);
}
fn cFlt(r: *[7]u32) void {
    for (r[0..4]) |*v| v.* = flt(v.*);
}
/// A is a double, B's low dword a float.
fn cDblFlt(r: *[7]u32) void {
    cDbl(r);
    r[2] = flt(r[2]);
}
/// A is an 80-bit value at [esp] with the integer bit set.
fn cExt(r: *[7]u32) void {
    r[1] |= 0x80000000;
    r[2] = (r[2] & 0xFFFF8000) | (0x3FFF - 30 + (r[2] & 63));
}
/// A spans the integer ranges, and B's low word is a control word with a random RC.
fn cInt(r: *[7]u32) void {
    r[1] = dbl(r[1], 1021, 68);
    r[2] = 0x027F | (r[2] & 0xC00);
}
/// As cInt, with small integers and halves only, so ties and both signs occur.
fn cHalf(r: *[7]u32) void {
    const v = @as(f64, @floatFromInt(@as(i32, @bitCast(r[0])) >> 20)) / 2;
    const bits: u64 = @bitCast(v);
    r[0] = @truncate(bits);
    r[1] = @truncate(bits >> 32);
    r[2] = 0x027F | (r[2] & 0xC00);
}
/// A spans the float range with its subnormals and overflows.
fn cNarrow(r: *[7]u32) void {
    r[1] = dbl(r[1], 868, 290);
    r[2] = 0x027F | (r[2] & 0xC00);
}

/// Less, equal, greater and unordered: a third of the vectors set B = A, and some make A a quiet NaN.
fn cCmp(r: *[7]u32) void {
    const pick = r[4] % 6;
    cDbl(r);
    if (pick < 2) {
        r[2] = r[0];
        r[3] = r[1];
    }
    if (pick == 2) r[1] = 0x7FF80000;
}
/// As cCmp for an m32 B: A is a float value half of the time, so it can equal B.
fn cCmpFlt(r: *[7]u32) void {
    const pick = r[4] % 6;
    cDblFlt(r);
    if (pick < 3) {
        const bits: u64 = @bitCast(@as(f64, @as(f32, @bitCast(r[2]))));
        r[0] = @truncate(bits);
        r[1] = @truncate(bits >> 32);
    }
    if (pick == 3) r[1] = 0x7FF80000;
}
/// Small integers on both sides, for the integer compares and ftst (zero included).
fn cCmpInt(r: *[7]u32) void {
    const a = @as(i32, @bitCast(r[0])) >> 30;
    const bits: u64 = @bitCast(@as(f64, @floatFromInt(a)));
    r[0] = @truncate(bits);
    r[1] = @truncate(bits >> 32);
    r[2] = @bitCast(@as(i32, @bitCast(r[2])) >> 30);
    if (r[4] % 6 == 0) r[1] = 0x7FF80000;
}

/// Small halves over small odd integers, so zero remainders and every sign and quotient occur.
fn cRem(r: *[7]u32) void {
    const a: u64 = @bitCast(@as(f64, @floatFromInt(@as(i32, @bitCast(r[0])) >> 22)) / 2);
    const b: u64 = @bitCast(@as(f64, @floatFromInt((@as(i32, @bitCast(r[2])) >> 27) | 1)));
    r[0] = @truncate(a);
    r[1] = @truncate(a >> 32);
    r[2] = @truncate(b);
    r[3] = @truncate(b >> 32);
}
/// Any two finite doubles whose exponents are less than 64 apart.
fn cRemWide(r: *[7]u32) void {
    r[1] = dbl(r[1], 1003, 63);
    r[3] = dbl(r[3], 1003, 1);
}

const fprem = [_]u8{ 0xD9, 0xF8 };

/// `fnstsw ax`, keep C0, C2, C3 and TOP (C1 and the exception flags are not modelled), store at [esp].
const sw_a = [_]u8{ 0xDF, 0xE0 } ++ [_]u8{ 0x25, 0x00, 0x7D, 0xFF, 0xFF } ++ [_]u8{ 0x89, 0x04, 0x24 };
const drop = [_]u8{ 0xDD, 0xD8 };

const compares = [_]Fixture{
    .{ .name = "fcom_st1", .code = &(ab ++ [_]u8{ 0xD8, 0xD1 } ++ sw_a ++ drop ++ drop), .constrain = &cCmp },
    .{ .name = "fcomp_st1", .code = &(ab ++ [_]u8{ 0xD8, 0xD9 } ++ sw_a ++ st_b), .constrain = &cCmp },
    .{ .name = "fcompp", .code = &(ab ++ [_]u8{ 0xDE, 0xD9 } ++ sw_a), .constrain = &cCmp },
    .{ .name = "fucom_st1", .code = &(ab ++ [_]u8{ 0xDD, 0xE1 } ++ sw_a ++ drop ++ drop), .constrain = &cCmp },
    .{ .name = "fucomp_st1", .code = &(ab ++ [_]u8{ 0xDD, 0xE9 } ++ sw_a ++ st_b), .constrain = &cCmp },
    .{ .name = "fucompp", .code = &(ab ++ [_]u8{ 0xDA, 0xE9 } ++ sw_a), .constrain = &cCmp },
    .{ .name = "fcom_m32", .code = &(ld_a ++ m(0xD8, 2, 8) ++ sw_a ++ drop), .constrain = &cCmpFlt },
    .{ .name = "fcomp_m32", .code = &(ld_a ++ m(0xD8, 3, 8) ++ sw_a), .constrain = &cCmpFlt },
    .{ .name = "fcom_m64", .code = &(ld_a ++ m(0xDC, 2, 8) ++ sw_a ++ drop), .constrain = &cCmp },
    .{ .name = "fcomp_m64", .code = &(ld_a ++ m(0xDC, 3, 8) ++ sw_a), .constrain = &cCmp },
    .{ .name = "ficom_m32", .code = &(ld_a ++ m(0xDA, 2, 8) ++ sw_a ++ drop), .constrain = &cCmpInt },
    .{ .name = "ficomp_m32", .code = &(ld_a ++ m(0xDA, 3, 8) ++ sw_a), .constrain = &cCmpInt },
    .{ .name = "ficom_m16", .code = &(ld_a ++ m(0xDE, 2, 8) ++ sw_a ++ drop), .constrain = &cCmpInt },
    .{ .name = "ficomp_m16", .code = &(ld_a ++ m(0xDE, 3, 8) ++ sw_a), .constrain = &cCmpInt },
    .{ .name = "ftst", .code = &(ld_a ++ [_]u8{ 0xD9, 0xE4 } ++ sw_a ++ drop), .constrain = &cCmpInt },
    // fnstsw m16, then and word [esp], 0x7D00.
    .{ .name = "fnstsw_m16", .code = &(ld_a ++ m(0xDC, 3, 8) ++ m(0xDD, 7, 0) ++ [_]u8{ 0x66, 0x81, 0x24, 0x24, 0x00, 0x7D }), .constrain = &cCmp },
};

const fixtures = compares ++ [_]Fixture{
    .{ .name = "fld_fstp_m64", .code = &(ab ++ both), .constrain = &cDbl },
    .{ .name = "fld_fstp_m32", .code = &(m(0xD9, 0, 0) ++ m(0xD9, 0, 4) ++ m(0xD9, 3, 0) ++ st_b), .constrain = &cFlt },
    .{ .name = "fst_m32_m64", .code = &(ab ++ m(0xD9, 2, 0) ++ m(0xDD, 2, 8) ++ [_]u8{ 0xDD, 0xD8, 0xDD, 0xD8 }), .constrain = &cDbl },
    .{ .name = "fstp_m32_rc", .code = &(cw_b ++ ld_a ++ m(0xD9, 3, 0)), .constrain = &cNarrow },
    .{ .name = "fst_m32_rc", .code = &(cw_b ++ ld_a ++ m(0xD9, 2, 0) ++ [_]u8{ 0xDD, 0xD8 }), .constrain = &cNarrow },
    .{ .name = "fld_m80", .code = &(m(0xDB, 5, 0) ++ st_a), .constrain = &cExt },
    .{ .name = "fstp_m80", .code = &(ld_a ++ m(0xDB, 7, 0)), .constrain = &cDbl },
    .{ .name = "fld_st1", .code = &(ab ++ [_]u8{ 0xD9, 0xC1 } ++ st_b ++ st_a ++ [_]u8{ 0xDD, 0xD8 }), .constrain = &cDbl },
    .{ .name = "fld_st0", .code = &(ab ++ [_]u8{ 0xD9, 0xC0 } ++ both ++ [_]u8{ 0xDD, 0xD8 }), .constrain = &cDbl },
    .{ .name = "fst_st1", .code = &(ab ++ [_]u8{ 0xDD, 0xD1 } ++ both), .constrain = &cDbl },
    .{ .name = "fstp_st2", .code = &(ab ++ [_]u8{ 0xD9, 0xC1, 0xD9, 0xE0, 0xDD, 0xDA } ++ both), .constrain = &cDbl },
    .{ .name = "fxch_st1", .code = &(ab ++ [_]u8{ 0xD9, 0xC9 } ++ both), .constrain = &cDbl },
    .{ .name = "fxch_st2", .code = &(ab ++ [_]u8{ 0xD9, 0xE8, 0xD9, 0xCA } ++ both ++ [_]u8{ 0xDD, 0xD8 }), .constrain = &cDbl },
    .{ .name = "ffree_fninit", .code = &(ab ++ [_]u8{ 0xDD, 0xC1 } ++ st_a ++ [_]u8{ 0xDB, 0xE3 } ++ m(0xD9, 7, 8)), .constrain = &cDbl },
    .{ .name = "fprem", .code = &(ld_b ++ ld_a ++ fprem ++ both), .constrain = &cDbl },
    .{ .name = "fprem_small", .code = &(ld_b ++ ld_a ++ fprem ++ both), .constrain = &cRem },
    .{ .name = "fprem_wide", .code = &(ld_b ++ ld_a ++ fprem ++ both), .constrain = &cRemWide },
    .{ .name = "fprem_sw", .code = &(ld_b ++ ld_a ++ fprem ++ sw_a ++ drop ++ drop), .constrain = &cDbl },
    .{ .name = "fprem_small_sw", .code = &(ld_b ++ ld_a ++ fprem ++ sw_a ++ drop ++ drop), .constrain = &cRem },
    .{ .name = "fprem_wide_sw", .code = &(ld_b ++ ld_a ++ fprem ++ sw_a ++ drop ++ drop), .constrain = &cRemWide },
} ++ arithReg() ++ arithMem(0xD8, "m32", &cDblFlt) ++ arithMem(0xDC, "m64", &cDbl) ++
    arithMem(0xDA, "i32", &cDbl) ++ arithMem(0xDE, "i16", &cDbl) ++ consts() ++ [_]Fixture{
    .{ .name = "fchs", .code = &(ld_a ++ [_]u8{ 0xD9, 0xE0 } ++ st_a), .constrain = &cDbl },
    .{ .name = "fabs", .code = &(ld_a ++ [_]u8{ 0xD9, 0xE1 } ++ st_a), .constrain = &cDbl },
    .{ .name = "fwait_fnop", .code = &(ld_a ++ [_]u8{ 0x9B, 0xD9, 0xD0 } ++ st_a), .constrain = &cDbl },
    .{ .name = "fldcw_fnstcw", .code = &(cw_b ++ m(0xD9, 7, 0)), .constrain = &cInt },
    .{ .name = "frndint_rc", .code = &(cw_b ++ ld_a ++ [_]u8{ 0xD9, 0xFC } ++ st_a), .constrain = &cInt },
    .{ .name = "frndint_half", .code = &(cw_b ++ ld_a ++ [_]u8{ 0xD9, 0xFC } ++ st_a), .constrain = &cHalf },
    .{ .name = "fild_m16", .code = &(m(0xDF, 0, 0) ++ st_b) },
    .{ .name = "fild_m32", .code = &(m(0xDB, 0, 0) ++ st_b) },
    .{ .name = "fild_m64", .code = &(m(0xDF, 5, 0) ++ st_b) },
    // The shadow keeps all 64 bits through fxch, fld st(i) and fstp st(i).
    .{ .name = "fild_fistp_m64_exact", .code = &(m(0xDF, 5, 0) ++ m(0xDF, 5, 8) ++ [_]u8{ 0xD9, 0xC9, 0xD9, 0xC1, 0xDD, 0xDA } ++ m(0xDF, 7, 0) ++ m(0xDF, 7, 8)) },
    .{ .name = "fistp_m64", .code = &(cw_b ++ ld_a ++ m(0xDF, 7, 0)), .constrain = &cInt },
    .{ .name = "fistp_m32", .code = &(cw_b ++ ld_a ++ m(0xDB, 3, 0)), .constrain = &cInt },
    .{ .name = "fist_m32", .code = &(cw_b ++ ld_a ++ m(0xDB, 2, 0) ++ [_]u8{ 0xDD, 0xD8 }), .constrain = &cInt },
    .{ .name = "fistp_m16", .code = &(cw_b ++ ld_a ++ m(0xDF, 3, 0)), .constrain = &cInt },
    .{ .name = "fist_m16", .code = &(cw_b ++ ld_a ++ m(0xDF, 2, 0) ++ [_]u8{ 0xDD, 0xD8 }), .constrain = &cInt },
    .{ .name = "fistp_m32_half", .code = &(cw_b ++ ld_a ++ m(0xDB, 3, 0)), .constrain = &cHalf },
};

const arith_regs = [_]u8{ 0, 1, 4, 5, 6, 7 };

/// D8, DC and DE with ST(1): every operand order, each with both stack slots stored back.
fn arithReg() [18]Fixture {
    comptime {
        @setEvalBranchQuota(100_000);
        var out: [18]Fixture = undefined;
        for ([_]u8{ 0xD8, 0xDC, 0xDE }, 0..) |op, g| for (arith_regs, 0..) |r, i| {
            const insn = [_]u8{ op, 0xC1 + r * 8 };
            const code = ab ++ insn ++ if (op == 0xDE) st_a else both;
            out[g * 6 + i] = .{ .name = std.fmt.comptimePrint("arith_{X}_{X}", .{ op, insn[1] }), .code = &code, .constrain = &cDbl };
        };
        return out;
    }
}

fn arithMem(comptime op: u8, comptime tag: []const u8, comptime con: *const fn (*[7]u32) void) [6]Fixture {
    comptime {
        @setEvalBranchQuota(100_000);
        var out: [6]Fixture = undefined;
        for (arith_regs, 0..) |r, i| {
            const code = ld_a ++ m(op, r, 8) ++ st_a;
            out[i] = .{ .name = std.fmt.comptimePrint("arith_{s}_{d}", .{ tag, r }), .code = &code, .constrain = con };
        }
        return out;
    }
}

fn consts() [7]Fixture {
    comptime {
        @setEvalBranchQuota(100_000);
        var out: [7]Fixture = undefined;
        for (&out, 0..) |*f, i| {
            const code = [_]u8{ 0xD9, 0xE8 + i } ++ st_a;
            f.* = .{ .name = std.fmt.comptimePrint("const_D9_{X}", .{0xE8 + i}), .code = &code };
        }
        return out;
    }
}

const stride: usize = 48;

fn va(k: usize) u32 {
    return corpus.image_base + 0x1000 + @as(u32, @intCast(k * stride));
}

test "x87: every fixture matches the native oracle at 53-bit precision" {
    const gpa = testing.allocator;
    const io = testing.io;
    var code: [fixtures.len * stride]u8 = @splat(0xCC);
    var vas: [fixtures.len]u32 = undefined;
    for (fixtures, 0..) |f, k| {
        const at = code[k * stride ..][0..stride];
        at[0..4].* = .{ 0x53, 0x52, 0x51, 0x50 };
        @memcpy(at[4..][0..f.code.len], f.code);
        at[4 + f.code.len ..][0..5].* = .{ 0x58, 0x59, 0x5A, 0x5B, 0xC3 };
        vas[k] = va(k);
    }
    const image = try corpus.buildTextImage(gpa, &code);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const layout = try pe32.readLayout(gpa, image, try pe32.identify(image, &diag));
    defer layout.deinit(gpa);
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, &.{}, &lift_err.writer)) {
        std.debug.print("x87: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "image.exe", .data = image });
    try tmp.dir.writeFile(io, .{ .sub_path = "module.ll", .data = w.text() });
    const ll = try corpus.joinPath(gpa, dir_path, "module.ll");
    defer gpa.free(ll);
    const image_path = try corpus.joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);
    const harness = try corpus.buildHarness(gpa, io, tmp.dir, dir_path, ll, &vas, "x87");
    defer gpa.free(harness);
    const oracle = try corpus.buildOracle(gpa, io, dir_path);
    defer gpa.free(oracle);
    var bad: usize = 0;
    for (fixtures, 0..) |f, k| {
        const vectors = try corpus.vectorText(gpa, vas[k], 0, f.constrain);
        defer gpa.free(vectors);
        const native = try corpus.runTool(gpa, io, tmp.dir, oracle, image_path, vectors, "native");
        defer native.deinit(gpa);
        const lifted = try corpus.runTool(gpa, io, tmp.dir, harness, image_path, vectors, "lifted");
        defer lifted.deinit(gpa);
        corpus.requireAgree(f.name, lifted, native) catch {
            bad += 1;
        };
    }
    if (bad != 0) return error.Diverged;
    std.debug.print("x87: {d} fixtures agree with the native oracle on {d} vectors each\n", .{ fixtures.len, corpus.vectors_per_case });
}

test "x87: every encoding the lowering accepts has an oracle fixture" {
    var covered: [fixtures.len * 12]x87.Form = undefined;
    var n: usize = 0;
    for (fixtures) |f| {
        var at: usize = 0;
        while (at < f.code.len) {
            const r = decode.decodeOne(f.code[at..], 0);
            try testing.expect(r.ok);
            at += r.insn.length;
            const d = x87.formOf(f.code[at - r.insn.length ..]) orelse continue; // integer glue
            covered[n] = d.form;
            n += 1;
        }
    }
    var op: u16 = 0xD8;
    while (op <= 0xDF) : (op += 1) for (0..256) |modrm| {
        const d = x87.formOf(&.{ @intCast(op), @intCast(modrm) }) orelse continue;
        const found = for (covered[0..n]) |c| {
            if (std.meta.eql(c, d.form)) break true;
        } else false;
        if (!found) {
            std.debug.print("x87: {X} {X:0>2} is lowered with no fixture\n", .{ op, modrm });
            return error.NoFixture;
        }
    };
}
