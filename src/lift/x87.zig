const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");

/// x87 lowering (Phase 5, 05-PRECISION-POLICY.md option b): the stack is the header's shift model.
/// `@g_st[0]` is ST(0), and every push and pop moves the eight doubles, their int64 shadows
/// (`@g_st_i64`) and `@g_fp_top`, all in the shared globals, so a C fallback body sees the same stack.
/// Forms are keyed by encoding, never by mnemonic (P5-10). Tags, exception flags, NaN payloads and the
/// precision-control field are not modelled (P5-05): `ffree` changes no value and `fwait` does nothing.
/// Compares keep C0, C2 and C3 in a per-function local (P5-06), so a status read in a function with no
/// compare is refused. RC is honoured for integer stores, `frndint` and m32 stores; arithmetic always rounds to nearest.
pub const Mem = enum { f32, f64, f80, i16, i32, i64 };
pub const Op = enum { add, mul, sub, subr, div, divr };
pub const Const = enum { one, l2t, l2e, pi, lg2, ln2, zero };

pub const Form = union(enum) {
    fld_mem: Mem,
    fst_mem: struct { mem: Mem, pop: bool },
    fld_st,
    fst_st: struct { pop: bool },
    fxch,
    ffree,
    /// ST(0) = ST(0) op memory.
    arith_mem: struct { op: Op, mem: Mem },
    /// ST(0) = ST(0) op ST(i).
    arith_st0_op: Op,
    /// ST(i) = ST(i) op ST(0), then an optional pop.
    arith_sti: struct { op: Op, pop: bool },
    konst: Const,
    fchs,
    fabs,
    frndint,
    fldcw,
    fnstcw,
    fwait,
    fninit,
    fnop,
    /// Compares set C0, C2 and C3. Unordered and ordered compares differ only in the IE flag, which is
    /// not modelled; `ucom` keeps them apart for the fixture check.
    fcom_mem: struct { mem: Mem, pop: bool },
    fcom_st: struct { pops: u2, ucom: bool },
    ftst,
    /// ST(0) = the remainder of ST(0) / ST(1), quotient truncated. Sets the condition bits.
    fprem,
    fnstsw_ax,
    fnstsw_mem,
};

pub const Decoded = struct { form: Form, i: u3 };

/// The lowered form of an instruction, or null when it is not an x87 form this module lowers.
pub fn formOf(bytes: []const u8) ?Decoded {
    var at: usize = 0;
    while (at < bytes.len) : (at += 1) switch (bytes[at]) {
        0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66 => {},
        else => break,
    };
    if (at >= bytes.len) return null;
    const op = bytes[at];
    if (op == 0x9B) return .{ .form = .fwait, .i = 0 };
    if (op < 0xD8 or op > 0xDF or at + 1 >= bytes.len) return null;
    const modrm = bytes[at + 1];
    const form = (if (modrm < 0xC0) memForm(op, @truncate(modrm >> 3)) else regForm(op, modrm)) orelse return null;
    return .{ .form = form, .i = if (modrm < 0xC0) 0 else @truncate(modrm) };
}

/// Null for /2 and /3, the compares.
fn memOp(reg: u3) ?Op {
    return switch (reg) {
        0 => .add,
        1 => .mul,
        2, 3 => null,
        4 => .sub,
        5 => .subr,
        6 => .div,
        7 => .divr,
    };
}

fn memForm(op: u8, reg: u3) ?Form {
    switch (op) {
        0xD8, 0xDA, 0xDC, 0xDE => {
            const mem: Mem = switch (op) {
                0xD8 => .f32,
                0xDA => .i32,
                0xDC => .f64,
                else => .i16,
            };
            const o = memOp(reg) orelse return .{ .fcom_mem = .{ .mem = mem, .pop = reg == 3 } };
            return .{ .arith_mem = .{ .op = o, .mem = mem } };
        },
        0xD9 => return switch (reg) {
            0 => .{ .fld_mem = .f32 },
            2, 3 => .{ .fst_mem = .{ .mem = .f32, .pop = reg == 3 } },
            5 => .fldcw,
            7 => .fnstcw,
            else => null,
        },
        0xDB => return switch (reg) {
            0 => .{ .fld_mem = .i32 },
            2, 3 => .{ .fst_mem = .{ .mem = .i32, .pop = reg == 3 } },
            5 => .{ .fld_mem = .f80 },
            7 => .{ .fst_mem = .{ .mem = .f80, .pop = true } },
            else => null,
        },
        0xDD => return switch (reg) {
            0 => .{ .fld_mem = .f64 },
            2, 3 => .{ .fst_mem = .{ .mem = .f64, .pop = reg == 3 } },
            7 => .fnstsw_mem,
            else => null,
        },
        0xDF => return switch (reg) {
            0 => .{ .fld_mem = .i16 },
            2, 3 => .{ .fst_mem = .{ .mem = .i16, .pop = reg == 3 } },
            5 => .{ .fld_mem = .i64 },
            7 => .{ .fst_mem = .{ .mem = .i64, .pop = true } },
            else => null,
        },
        else => return null,
    }
}

fn regForm(op: u8, modrm: u8) ?Form {
    const reg: u3 = @truncate(modrm >> 3);
    switch (op) {
        0xD8 => return .{ .arith_st0_op = memOp(reg) orelse return .{ .fcom_st = .{ .pops = @intCast(reg - 2), .ucom = false } } },
        0xDA => return if (modrm == 0xE9) .{ .fcom_st = .{ .pops = 2, .ucom = true } } else null,
        0xDF => return if (modrm == 0xE0) .fnstsw_ax else null,
        // With ST(i) as the destination the encodings swap: E0 is ST(0) - ST(i), E8 is ST(i) - ST(0).
        0xDC, 0xDE => {
            const o: Op = switch (reg) {
                0 => .add,
                1 => .mul,
                2, 3 => return if (op == 0xDE and modrm == 0xD9) .{ .fcom_st = .{ .pops = 2, .ucom = false } } else null,
                4 => .subr,
                5 => .sub,
                6 => .divr,
                7 => .div,
            };
            return .{ .arith_sti = .{ .op = o, .pop = op == 0xDE } };
        },
        0xD9 => return switch (modrm) {
            0xC0...0xC7 => .fld_st,
            0xC8...0xCF => .fxch,
            0xD0 => .fnop,
            0xE0 => .fchs,
            0xE1 => .fabs,
            0xE4 => .ftst,
            0xE8 => .{ .konst = .one },
            0xE9 => .{ .konst = .l2t },
            0xEA => .{ .konst = .l2e },
            0xEB => .{ .konst = .pi },
            0xEC => .{ .konst = .lg2 },
            0xED => .{ .konst = .ln2 },
            0xEE => .{ .konst = .zero },
            0xF8 => .fprem,
            0xFC => .frndint,
            else => null,
        },
        0xDB => return if (modrm == 0xE3) .fninit else null,
        0xDD => return switch (reg) {
            0 => .ffree,
            2 => .{ .fst_st = .{ .pop = false } },
            3 => .{ .fst_st = .{ .pop = true } },
            4, 5 => .{ .fcom_st = .{ .pops = @intCast(reg - 4), .ucom = true } },
            else => null,
        },
        else => return null,
    }
}

fn readSt(w: *ir.Writer, i: u3) !u32 {
    const t = w.tmp();
    try w.line("  %t{d} = load double, ptr getelementptr (i8, ptr @g_st, i64 {d}), align 8", .{ t, @as(u32, i) * 8 });
    return t;
}

fn readShadow(w: *ir.Writer, i: u3) !u32 {
    const t = w.tmp();
    try w.line("  %t{d} = load i64, ptr getelementptr (i8, ptr @g_st_i64, i64 {d}), align 8", .{ t, @as(u32, i) * 8 });
    return t;
}

fn writeSt(w: *ir.Writer, i: u3, v: u32) !void {
    try w.line("  store double %t{d}, ptr getelementptr (i8, ptr @g_st, i64 {d}), align 8", .{ v, @as(u32, i) * 8 });
}

fn writeShadow(w: *ir.Writer, i: u3, v: ir.Val) !void {
    try w.line("  store i64 {f}, ptr getelementptr (i8, ptr @g_st_i64, i64 {d}), align 8", .{ v, @as(u32, i) * 8 });
}

/// A computed value: the slot no longer holds what `fild` loaded, so its shadow is cleared.
fn writeResult(w: *ir.Writer, i: u3, v: u32) !void {
    try writeSt(w, i, v);
    try writeShadow(w, i, .{ .konst = 0 });
}

fn push(w: *ir.Writer, v: u32, shadow: ir.Val) !void {
    try w.line("  call void @pe_x87_push(double %t{d}, i64 {f})", .{ v, shadow });
}

fn pop(w: *ir.Writer) !void {
    try w.line("  call void @pe_x87_pop()", .{});
}

fn irType(mem: Mem) []const u8 {
    return switch (mem) {
        .f32 => "float",
        .f64 => "double",
        .f80 => "x86_fp80",
        .i16 => "i16",
        .i32 => "i32",
        .i64 => "i64",
    };
}

const Loaded = struct { value: u32, raw: u32 };

/// Load a memory operand and convert it to double.
fn loadMem(w: *ir.Writer, mem: Mem, ptr: u32) !Loaded {
    const raw = w.tmp();
    try w.line("  %t{d} = load {s}, ptr %t{d}, align 1", .{ raw, irType(mem), ptr });
    if (mem == .f64) return .{ .value = raw, .raw = raw };
    const cast = switch (mem) {
        .f32 => "fpext",
        .f80 => "fptrunc",
        else => "sitofp",
    };
    const v = w.tmp();
    try w.line("  %t{d} = {s} {s} %t{d} to double", .{ v, cast, irType(mem), raw });
    return .{ .value = v, .raw = raw };
}

fn storeMem(w: *ir.Writer, mem: Mem, ptr: u32) !void {
    const v = try readSt(w, 0);
    var out = v;
    switch (mem) {
        .f64 => {},
        .f80 => {
            out = w.tmp();
            try w.line("  %t{d} = fpext double %t{d} to x86_fp80", .{ out, v });
        },
        .f32 => {
            out = w.tmp();
            try w.line("  %t{d} = call float @pe_x87_to_f32(double %t{d})", .{ out, v });
        },
        .i16, .i32 => {
            out = w.tmp();
            try w.line("  %t{d} = call {s} @pe_x87_to_{s}(double %t{d})", .{ out, irType(mem), irType(mem), v });
        },
        .i64 => {
            const sh = try readShadow(w, 0);
            out = w.tmp();
            try w.line("  %t{d} = call i64 @pe_x87_to_i64(double %t{d}, i64 %t{d})", .{ out, v, sh });
        },
    }
    // Ten bytes for x86_fp80.
    try w.line("  store {s} %t{d}, ptr %t{d}, align 1", .{ irType(mem), out, ptr });
}

/// `a op b`, or `b op a` for the reversed forms.
fn arith(w: *ir.Writer, op: Op, a: u32, b: u32) !u32 {
    const rev = op == .subr or op == .divr;
    const name = switch (op) {
        .add => "fadd",
        .mul => "fmul",
        .sub, .subr => "fsub",
        .div, .divr => "fdiv",
    };
    const t = w.tmp();
    try w.line("  %t{d} = {s} double %t{d}, %t{d}", .{ t, name, if (rev) b else a, if (rev) a else b });
    return t;
}

/// Compare ST(0) with a double temporary, or with zero, into the function's condition bits (P5-06).
fn compare(w: *ir.Writer, b: ?u32, pops: u2) !void {
    const a = try readSt(w, 0);
    const t = w.tmp();
    if (b) |v| {
        try w.line("  %t{d} = call i32 @pe_x87_cmp(double %t{d}, double %t{d})", .{ t, a, v });
    } else {
        try w.line("  %t{d} = call i32 @pe_x87_cmp(double %t{d}, double 0.0)", .{ t, a });
    }
    try w.line("  store i32 %t{d}, ptr %x87_cc, align 4", .{t});
    for (0..pops) |_| try pop(w);
}

/// True for a form that writes the condition bits.
pub fn isCompare(form: Form) bool {
    return switch (form) {
        .fcom_mem, .fcom_st, .ftst, .fprem => true,
        else => false,
    };
}

/// True for a form that reads them.
pub fn isStatusRead(form: Form) bool {
    return form == .fnstsw_ax or form == .fnstsw_mem;
}

fn constBits(c: Const) u64 {
    return @bitCast(@as(f64, switch (c) {
        .one => 1.0,
        .l2t => 3.32192809488736234787031942948939018,
        .l2e => 1.44269504088896340735992468100189214,
        .pi => 3.14159265358979323846264338327950288,
        .lg2 => 0.301029995663981195213738894724493027,
        .ln2 => 0.693147180559945309417232121458176568,
        .zero => 0.0,
    }));
}

/// Lower one form. `ptr` is the guest pointer temporary of the memory operand; the caller resolves it
/// for every form with one.
pub fn lower(w: *ir.Writer, d: Decoded, ptr: ?u32) !void {
    const i = d.i;
    switch (d.form) {
        .fwait, .ffree, .fnop => {},
        .fld_mem => |m| {
            const v = try loadMem(w, m, ptr.?);
            try push(w, v.value, if (m == .i64) .{ .tmp = v.raw } else .{ .konst = 0 });
        },
        .fst_mem => |f| {
            try storeMem(w, f.mem, ptr.?);
            if (f.pop) try pop(w);
        },
        .fld_st => {
            const v = try readSt(w, i);
            const sh = try readShadow(w, i);
            try push(w, v, .{ .tmp = sh });
        },
        .fst_st => |f| {
            const v = try readSt(w, 0);
            const sh = try readShadow(w, 0);
            try writeSt(w, i, v);
            try writeShadow(w, i, .{ .tmp = sh });
            if (f.pop) try pop(w);
        },
        .fxch => {
            const a = try readSt(w, 0);
            const as = try readShadow(w, 0);
            const b = try readSt(w, i);
            const bs = try readShadow(w, i);
            try writeSt(w, 0, b);
            try writeShadow(w, 0, .{ .tmp = bs });
            try writeSt(w, i, a);
            try writeShadow(w, i, .{ .tmp = as });
        },
        .arith_mem => |f| {
            const b = try loadMem(w, f.mem, ptr.?);
            const a = try readSt(w, 0);
            try writeResult(w, 0, try arith(w, f.op, a, b.value));
        },
        .arith_st0_op => |op| {
            const a = try readSt(w, 0);
            const b = try readSt(w, i);
            try writeResult(w, 0, try arith(w, op, a, b));
        },
        .arith_sti => |f| {
            const a = try readSt(w, i);
            const b = try readSt(w, 0);
            try writeResult(w, i, try arith(w, f.op, a, b));
            if (f.pop) try pop(w);
        },
        .konst => |c| {
            const t = w.tmp();
            try w.line("  %t{d} = bitcast i64 {d} to double", .{ t, constBits(c) });
            try push(w, t, .{ .konst = 0 });
        },
        .fchs => {
            const a = try readSt(w, 0);
            const t = w.tmp();
            try w.line("  %t{d} = fneg double %t{d}", .{ t, a });
            try writeResult(w, 0, t);
        },
        .fabs, .frndint => {
            const a = try readSt(w, 0);
            const t = w.tmp();
            try w.line("  %t{d} = call double @{s}(double %t{d})", .{ t, if (d.form == .fabs) "llvm.fabs.f64" else "pe_x87_round", a });
            try writeResult(w, 0, t);
        },
        .fldcw, .fnstcw => {
            const t = w.tmp();
            const load = d.form == .fldcw;
            if (load) {
                try w.line("  %t{d} = load i16, ptr %t{d}, align 1", .{ t, ptr.? });
                try w.line("  store i16 %t{d}, ptr @g_fpu_cw, align 2", .{t});
            } else {
                try w.line("  %t{d} = load i16, ptr @g_fpu_cw, align 2", .{t});
                try w.line("  store i16 %t{d}, ptr %t{d}, align 1", .{ t, ptr.? });
            }
        },
        .fcom_mem => |f| {
            const b = try loadMem(w, f.mem, ptr.?);
            try compare(w, b.value, @intFromBool(f.pop));
        },
        .fcom_st => |f| {
            const b = try readSt(w, i);
            try compare(w, b, f.pops);
        },
        .ftst => try compare(w, null, 0),
        .fprem => {
            const a = try readSt(w, 0);
            const b = try readSt(w, 1);
            const r = w.tmp();
            try w.line("  %t{d} = frem double %t{d}, %t{d}", .{ r, a, b });
            const cc = w.tmp();
            try w.line("  %t{d} = call i32 @pe_x87_prem_cc(double %t{d}, double %t{d}, double %t{d})", .{ cc, a, b, r });
            try w.line("  store i32 %t{d}, ptr %x87_cc, align 4", .{cc});
            try writeResult(w, 0, r);
        },
        .fnstsw_ax, .fnstsw_mem => {
            const cc = w.tmp();
            try w.line("  %t{d} = load i32, ptr %x87_cc, align 4", .{cc});
            const sw = w.tmp();
            try w.line("  %t{d} = call i32 @pe_x87_sw(i32 %t{d})", .{ sw, cc });
            if (ptr) |p| {
                const t = w.tmp();
                try w.line("  %t{d} = trunc i32 %t{d} to i16", .{ t, sw });
                try w.line("  store i16 %t{d}, ptr %t{d}, align 1", .{ t, p });
            } else {
                const eax = w.tmp();
                try w.line("  %t{d} = load i32, ptr %r_eax, align 4", .{eax});
                const high = w.tmp();
                try w.line("  %t{d} = and i32 %t{d}, -65536", .{ high, eax });
                const new = w.tmp();
                try w.line("  %t{d} = or i32 %t{d}, %t{d}", .{ new, high, sw });
                try w.line("  store i32 %t{d}, ptr %r_eax, align 4", .{new});
            }
        },
        .fninit => {
            if (w.x87_cc) try w.line("  store i32 0, ptr %x87_cc, align 4", .{});
            try w.line("  store i16 895, ptr @g_fpu_cw, align 2", .{});
            try w.line("  store i32 0, ptr @g_fp_top, align 4", .{});
        },
    }
}

/// The externs (recomp_types.h g_st, g_fp_top, g_fpu_cw, g_st_i64) and the shared helpers. Written once,
/// at the end of a module that lowered an x87 form; a module without one is unchanged.
/// Every float-to-integer conversion is range checked first, because an out-of-range `fptosi` is poison.
const support =
    \\@g_st = external global [8 x double]
    \\@g_fp_top = external global i32
    \\@g_fpu_cw = external global i16
    \\@g_st_i64 = external global [8 x i64]
    \\declare void @llvm.memmove.p0.p0.i64(ptr, ptr, i64, i1)
    \\declare double @llvm.fabs.f64(double)
    \\declare double @llvm.roundeven.f64(double)
    \\declare double @llvm.floor.f64(double)
    \\declare double @llvm.ceil.f64(double)
    \\declare double @llvm.trunc.f64(double)
    \\declare i32 @llvm.fptosi.sat.i32.f64(double)
    \\define internal void @pe_x87_push(double %v, i64 %sh) {
    \\  call void @llvm.memmove.p0.p0.i64(ptr align 8 getelementptr (i8, ptr @g_st, i64 8), ptr align 8 @g_st, i64 56, i1 false)
    \\  call void @llvm.memmove.p0.p0.i64(ptr align 8 getelementptr (i8, ptr @g_st_i64, i64 8), ptr align 8 @g_st_i64, i64 56, i1 false)
    \\  store double %v, ptr @g_st, align 8
    \\  store i64 %sh, ptr @g_st_i64, align 8
    \\  %top = load i32, ptr @g_fp_top, align 4
    \\  %new = add i32 %top, 1
    \\  store i32 %new, ptr @g_fp_top, align 4
    \\  ret void
    \\}
    \\define internal void @pe_x87_pop() {
    \\  call void @llvm.memmove.p0.p0.i64(ptr align 8 @g_st, ptr align 8 getelementptr (i8, ptr @g_st, i64 8), i64 56, i1 false)
    \\  call void @llvm.memmove.p0.p0.i64(ptr align 8 @g_st_i64, ptr align 8 getelementptr (i8, ptr @g_st_i64, i64 8), i64 56, i1 false)
    \\  store double 0.0, ptr getelementptr (i8, ptr @g_st, i64 56), align 8
    \\  store i64 0, ptr getelementptr (i8, ptr @g_st_i64, i64 56), align 8
    \\  %top = load i32, ptr @g_fp_top, align 4
    \\  %new = sub i32 %top, 1
    \\  store i32 %new, ptr @g_fp_top, align 4
    \\  ret void
    \\}
    \\; C0 (bit 8) for less, C3 (bit 14) for equal, C0, C2 and C3 for unordered.
    \\define internal i32 @pe_x87_cmp(double %a, double %b) {
    \\  %lt = fcmp olt double %a, %b
    \\  %eq = fcmp oeq double %a, %b
    \\  %un = fcmp uno double %a, %b
    \\  %c1 = select i1 %lt, i32 256, i32 0
    \\  %c2 = select i1 %eq, i32 16384, i32 %c1
    \\  %c3 = select i1 %un, i32 17664, i32 %c2
    \\  ret i32 %c3
    \\}
    \\; fprem: C0 and C3 are bits 2 and 1 of the quotient's magnitude (C1, bit 0, is not modelled). The
    \\; remainder by 8b less the remainder by b is b times those bits. C2 is always clear: the CPU stops
    \\; early and sets it when the exponents are 64 or more apart, and a loop on it ends at this value.
    \\define internal i32 @pe_x87_prem_cc(double %a, double %b, double %r) {
    \\  %b8 = fmul double %b, 8.0
    \\  %r8 = frem double %a, %b8
    \\  %d = fsub double %r8, %r
    \\  %f = fdiv double %d, %b
    \\  %m = call double @llvm.fabs.f64(double %f)
    \\  %n = call double @llvm.roundeven.f64(double %m)
    \\  %q = call i32 @llvm.fptosi.sat.i32.f64(double %n)
    \\  %q2 = and i32 %q, 4
    \\  %c0 = shl i32 %q2, 6
    \\  %q1 = and i32 %q, 2
    \\  %c3 = shl i32 %q1, 13
    \\  %cc = or i32 %c0, %c3
    \\  ret i32 %cc
    \\}
    \\; The status word: the condition bits, and TOP (bits 11-13), which goes down as g_fp_top goes up.
    \\define internal i32 @pe_x87_sw(i32 %cc) {
    \\  %n = load i32, ptr @g_fp_top, align 4
    \\  %neg = sub i32 0, %n
    \\  %top = and i32 %neg, 7
    \\  %pos = shl i32 %top, 11
    \\  %sw = or i32 %cc, %pos
    \\  ret i32 %sw
    \\}
    \\define internal i16 @pe_x87_rc() {
    \\  %cw = load i16, ptr @g_fpu_cw, align 2
    \\  %s = lshr i16 %cw, 10
    \\  %rc = and i16 %s, 3
    \\  ret i16 %rc
    \\}
    \\define internal double @pe_x87_round(double %v) {
    \\  %rc = call i16 @pe_x87_rc()
    \\  switch i16 %rc, label %near [
    \\    i16 1, label %down
    \\    i16 2, label %up
    \\    i16 3, label %chop
    \\  ]
    \\near:
    \\  %n = call double @llvm.roundeven.f64(double %v)
    \\  ret double %n
    \\down:
    \\  %d = call double @llvm.floor.f64(double %v)
    \\  ret double %d
    \\up:
    \\  %u = call double @llvm.ceil.f64(double %v)
    \\  ret double %u
    \\chop:
    \\  %c = call double @llvm.trunc.f64(double %v)
    \\  ret double %c
    \\}
    \\; The nearest float, moved one step on its bit pattern when RC asks for the other neighbour.
    \\define internal float @pe_x87_to_f32(double %v) {
    \\  %f = fptrunc double %v to float
    \\  %back = fpext float %f to double
    \\  %rc = call i16 @pe_x87_rc()
    \\  %neg = fcmp olt double %v, 0.0
    \\  %gt = fcmp ogt double %back, %v
    \\  %lt = fcmp olt double %back, %v
    \\  %isdn = icmp eq i16 %rc, 1
    \\  %isup = icmp eq i16 %rc, 2
    \\  %ischop = icmp eq i16 %rc, 3
    \\  %pos = xor i1 %neg, true
    \\  %chopdn = and i1 %ischop, %pos
    \\  %chopup = and i1 %ischop, %neg
    \\  %wantdn = or i1 %isdn, %chopdn
    \\  %wantup = or i1 %isup, %chopup
    \\  %godn = and i1 %wantdn, %gt
    \\  %goup = and i1 %wantup, %lt
    \\  %go = or i1 %godn, %goup
    \\  %grow = xor i1 %goup, %neg
    \\  %step = select i1 %grow, i32 1, i32 -1
    \\  %delta = select i1 %go, i32 %step, i32 0
    \\  %bits = bitcast float %f to i32
    \\  %moved = add i32 %bits, %delta
    \\  %r = bitcast i32 %moved to float
    \\  ret float %r
    \\}
    \\define internal i32 @pe_x87_to_i32(double %v) {
    \\  %r = call double @pe_x87_round(double %v)
    \\  %lo = fcmp oge double %r, -2147483648.0
    \\  %hi = fcmp olt double %r, 2147483648.0
    \\  %ok = and i1 %lo, %hi
    \\  br i1 %ok, label %in, label %out
    \\in:
    \\  %i = fptosi double %r to i32
    \\  ret i32 %i
    \\out:
    \\  ret i32 -2147483648
    \\}
    \\define internal i16 @pe_x87_to_i16(double %v) {
    \\  %i = call i32 @pe_x87_to_i32(double %v)
    \\  %lo = icmp sge i32 %i, -32768
    \\  %hi = icmp sle i32 %i, 32767
    \\  %ok = and i1 %lo, %hi
    \\  %t = trunc i32 %i to i16
    \\  %r = select i1 %ok, i16 %t, i16 -32768
    \\  ret i16 %r
    \\}
    \\define internal i64 @pe_x87_to_i64(double %v, i64 %sh) {
    \\  %pushed = sitofp i64 %sh to double
    \\  %same = fcmp oeq double %v, %pushed
    \\  br i1 %same, label %exact, label %conv
    \\exact:
    \\  ret i64 %sh
    \\conv:
    \\  %r = call double @pe_x87_round(double %v)
    \\  %lo = fcmp oge double %r, -9223372036854775808.0
    \\  %hi = fcmp olt double %r, 9223372036854775808.0
    \\  %ok = and i1 %lo, %hi
    \\  br i1 %ok, label %in, label %out
    \\in:
    \\  %i = fptosi double %r to i64
    \\  ret i64 %i
    \\out:
    \\  ret i64 -9223372036854775808
    \\}
    \\
;

/// Append the support block when the module's text uses the x87 state.
pub fn emitSupport(w: *ir.Writer) !void {
    const t = w.text();
    if (std.mem.indexOf(u8, t, "@g_st") == null and std.mem.indexOf(u8, t, "@pe_x87_") == null and
        std.mem.indexOf(u8, t, "@g_fpu_cw") == null) return;
    try w.append(support);
}
