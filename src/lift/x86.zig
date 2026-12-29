const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");
const ir = @import("ir.zig");
const flags = @import("flags.zig");
const alu = @import("alu.zig");
const shifts = @import("shift.zig");
const muldiv = @import("muldiv.zig");
const strings = @import("strings.zig");
const refuse = @import("refuse.zig");
const x87 = @import("x87.zig");
/// The refusal record type, named here because `Ctx` has a method called `refuse`.
const Diag = refuse.Diag;
const not_in_set = refuse.not_in_set;
const profile = @import("profile_recomp32.zig");
const Val = ir.Val;

/// Errors of lowering one instruction: a write failure, or a refusal already printed to `err`.
pub const Error = std.Io.Writer.Error || error{Refused};

/// What the caller does after an instruction: continue with the next one, or the function
/// has returned (the caller emits the exit contract).
pub const Step = enum { next, ret };

/// Index of esp in `profile.reg_names` (eax ecx edx ebx esp ebp esi edi).
const esp_index: u3 = 4;

/// A general-purpose register as Zydis names it: the encoding index (eax = 0 ... edi = 7), the
/// width in bits, and for the byte registers ah, ch, dh and bh whether it is the high byte.
/// Zydis values: AL=1..BH=8, AX=21..DI=28, EAX=37..EDI=44 (EnumRegister.h).
const RegRef = struct {
    gpr: u3,
    width: u8,
    high: bool = false,
};

fn regRef(zreg: u32) ?RegRef {
    return switch (zreg) {
        1...4 => .{ .gpr = @intCast(zreg - 1), .width = 8 },
        5...8 => .{ .gpr = @intCast(zreg - 5), .width = 8, .high = true },
        21...28 => .{ .gpr = @intCast(zreg - 21), .width = 16 },
        37...44 => .{ .gpr = @intCast(zreg - 37), .width = 32 },
        else => null,
    };
}

/// Mnemonic to ALU operation. Anything not listed here is not an ALU form.
const alu_names = [_]struct { name: []const u8, op: alu.Op }{
    .{ .name = "add", .op = .add },
    .{ .name = "adc", .op = .adc },
    .{ .name = "sub", .op = .sub },
    .{ .name = "sbb", .op = .sbb },
    .{ .name = "cmp", .op = .cmp },
    .{ .name = "neg", .op = .neg },
    .{ .name = "inc", .op = .inc },
    .{ .name = "dec", .op = .dec },
    .{ .name = "and", .op = .and_ },
    .{ .name = "or", .op = .or_ },
    .{ .name = "xor", .op = .xor },
    .{ .name = "test", .op = .test_ },
    .{ .name = "not", .op = .not },
};

/// SETcc mnemonics with their condition code (the low nibble of the opcode). Each code lists its
/// canonical spelling and the aliases a disassembler may print.
const setcc_names = [_]struct { name: []const u8, cc: u4 }{
    .{ .name = "seto", .cc = 0 },   .{ .name = "setno", .cc = 1 },
    .{ .name = "setb", .cc = 2 },   .{ .name = "setc", .cc = 2 },   .{ .name = "setnae", .cc = 2 },
    .{ .name = "setae", .cc = 3 },  .{ .name = "setnb", .cc = 3 },  .{ .name = "setnc", .cc = 3 },
    .{ .name = "sete", .cc = 4 },   .{ .name = "setz", .cc = 4 },
    .{ .name = "setne", .cc = 5 },  .{ .name = "setnz", .cc = 5 },
    .{ .name = "setbe", .cc = 6 },  .{ .name = "setna", .cc = 6 },
    .{ .name = "seta", .cc = 7 },   .{ .name = "setnbe", .cc = 7 },
    .{ .name = "sets", .cc = 8 },   .{ .name = "setns", .cc = 9 },
    .{ .name = "setp", .cc = 10 },  .{ .name = "setpe", .cc = 10 },
    .{ .name = "setnp", .cc = 11 }, .{ .name = "setpo", .cc = 11 },
    .{ .name = "setl", .cc = 12 },  .{ .name = "setnge", .cc = 12 },
    .{ .name = "setge", .cc = 13 }, .{ .name = "setnl", .cc = 13 },
    .{ .name = "setle", .cc = 14 }, .{ .name = "setng", .cc = 14 },
    .{ .name = "setg", .cc = 15 },  .{ .name = "setnle", .cc = 15 },
};

fn setccCode(mnem: []const u8) ?u4 {
    for (setcc_names) |e| {
        if (std.mem.eql(u8, e.name, mnem)) return e.cc;
    }
    return null;
}

fn aluOf(mnem: []const u8) ?alu.Op {
    for (alu_names) |e| {
        if (std.mem.eql(u8, e.name, mnem)) return e.op;
    }
    return null;
}

/// Legacy prefixes in front of one instruction. Only the operand-size prefix (0x66) is read from the
/// bytes here. Every other prefix (segments, lock, rep, address size) is read from the decoder
/// attributes by refuse.zig and strings.zig, so a refusal or a string form never depends on the raw
/// bytes (plan 04-07 task 3).
pub const Prefixes = struct {
    opsize16: bool = false,
};

pub fn scanPrefixes(bytes: []const u8) Prefixes {
    var out: Prefixes = .{};
    for (bytes) |b| {
        switch (b) {
            0x66 => out.opsize16 = true,
            0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x67, 0xF0, 0xF2, 0xF3 => {},
            else => return out, // the first non-prefix byte is the opcode
        }
    }
    return out;
}

/// Per-instruction state: the writer, the instruction, and where a refusal is reported.
const Ctx = struct {
    w: *ir.Writer,
    va: u32,
    insn: *const decode.Insn,
    err: *std.Io.Writer,
    opsize16: bool,
    /// VA of the function being lifted: a call restores g_cur_func to it.
    func_va: u32 = 0,
    /// Set at a refusal: the VA and reason the emitter reads (whole mode traps there, plan 06-03).
    diag: *Diag,

    fn mnem(self: Ctx) []const u8 {
        return decode.mnemonic(self.insn);
    }

    /// Refuse with a reason. Nothing is written to the module; the caller discards it.
    fn refuse(self: Ctx, reason: []const u8) Error {
        self.diag.* = .{ .va = self.va, .reason = reason };
        self.err.print("lift: 0x{x:0>8}: unsupported {s}: {s}\n", .{ self.va, self.mnem(), reason }) catch {};
        return error.Refused;
    }

    /// Refuse a mnemonic that no lowering covers: the same line as a table refusal, with the fixed
    /// reason that the mnemonic is outside the Phase 4 set.
    fn refuseBare(self: Ctx) Error {
        return self.refuse(not_in_set);
    }

    fn operand(self: Ctx, i: usize) Error!decode.PeOperand {
        return decode.operand(self.insn, i) orelse self.refuse("missing operand");
    }
};

/// Lower one decoded instruction at `va` into the current block. `bytes` are the instruction's
/// own bytes. Returns `.ret` when the instruction ends the function, `.next` otherwise. An
/// instruction outside this plan's forms is refused with the VA and mnemonic, and nothing is kept.
pub fn lowerInsn(
    w: *ir.Writer,
    va: u32,
    func_va: u32,
    bytes: []const u8,
    insn: *const decode.Insn,
    err: *std.Io.Writer,
    diag: *refuse.Diag,
) Error!Step {
    const pre = scanPrefixes(bytes);
    var ctx: Ctx = .{ .w = w, .va = va, .insn = insn, .err = err, .opsize16 = pre.opsize16, .func_va = func_va, .diag = diag };
    const mnem = decode.mnemonic(insn);
    // The refusal table runs before any handler, so a refused form never reaches one (T-04-17, T-04-18).
    if (refuse.check(insn, bytes)) |why| return ctx.refuse(why);

    // One comment per instruction with its VA and mnemonic. Both are fixed tokens; the writer
    // sanitises them anyway.
    var note_buf: [64]u8 = undefined;
    const note = std.fmt.bufPrint(&note_buf, "0x{X:0>8} {s}", .{ va, mnem }) catch "";
    try w.comment(note);

    if (x87.formOf(bytes)) |d| {
        if (x87.isStatusRead(d.form) and !w.x87_cc) return ctx.refuse(refuse.reason_x87_status);
        var ptr: ?u32 = null;
        var i: usize = 0;
        while (decode.operand(insn, i)) |op| : (i += 1) {
            if (op.type != decode.operand_memory) continue;
            ptr = try guestPtr(w, try memAddress(&ctx, op));
            break;
        }
        try x87.lower(w, d, ptr);
        return .next;
    }
    if (strings.formOf(mnem)) |form| {
        if (strings.hasIntegerIsa(insn)) {
            try strings.lower(w, va, form, insn);
            return .next;
        }
    }
    if (std.mem.eql(u8, mnem, "nop")) return .next;
    if (std.mem.eql(u8, mnem, "ret")) return lowerRet(&ctx);
    if (std.mem.eql(u8, mnem, "call")) return lowerCall(&ctx);
    if (std.mem.eql(u8, mnem, "mov")) {
        try lowerMov(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "movzx")) {
        try lowerExtend(&ctx, false);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "movsx")) {
        try lowerExtend(&ctx, true);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "lea")) {
        try lowerLea(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "les") or std.mem.eql(u8, mnem, "lds")) {
        try lowerLoadFar(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "xchg")) {
        try lowerXchg(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "push")) {
        try lowerPush(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "pop")) {
        try lowerPop(&ctx);
        return .next;
    }
    if (std.mem.startsWith(u8, mnem, "set")) {
        const cc = setccCode(mnem) orelse return ctx.refuseBare();
        try lowerSetcc(&ctx, cc);
        return .next;
    }
    if (aluOf(mnem)) |op| {
        try lowerAlu(&ctx, op);
        return .next;
    }
    if (shifts.opOf(mnem)) |op| {
        try lowerShift(&ctx, op);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "mul")) {
        try lowerMulOne(&ctx, false);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "imul")) {
        try lowerImul(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "div")) {
        try lowerDiv(&ctx, false);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "idiv")) {
        try lowerDiv(&ctx, true);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "cwd") or std.mem.eql(u8, mnem, "cdq") or
        std.mem.eql(u8, mnem, "cwde") or std.mem.eql(u8, mnem, "cbw"))
    {
        try lowerSignExt(&ctx, mnem);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "pushfd")) {
        try lowerPushfd(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "popfd")) {
        try lowerPopfd(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "pushad")) {
        try lowerPushad(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "popad")) {
        try lowerPopad(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "lahf")) {
        try lowerLahf(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "sahf")) {
        try lowerSahf(&ctx);
        return .next;
    }
    if (flagOpOf(mnem)) |op| {
        try lowerFlagOp(&ctx, op);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "leave")) {
        try lowerLeave(&ctx);
        return .next;
    }
    if (std.mem.eql(u8, mnem, "enter")) {
        try lowerEnter(&ctx);
        return .next;
    }
    return ctx.refuseBare();
}

/// `%tN = load i32, ptr %r_<reg>`: the full 32-bit register.
fn loadGpr(w: *ir.Writer, gpr: u3) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = load i32, ptr %r_{s}, align 4", .{ t, profile.reg_names[gpr] });
    return .{ .tmp = t };
}

/// Read a register at its own width. A high byte is shifted down first.
fn readReg(w: *ir.Writer, r: RegRef) !Val {
    const full = try loadGpr(w, r.gpr);
    if (r.width == 32) return full;
    var src = full;
    if (r.high) src = try alu.binop(w, "lshr", 32, full, .{ .konst = 8 });
    const t = w.tmp();
    try w.line("  %t{d} = trunc i32 {f} to {s}", .{ t, src, alu.intTy(r.width) });
    return .{ .tmp = t };
}

/// Write a register at its width. A 16-bit or 8-bit write merges into the 32-bit alloca and
/// keeps the other bits; no separate sub-register alloca exists (research Pattern 2).
fn writeReg(w: *ir.Writer, r: RegRef, v: Val) !void {
    const name = profile.reg_names[r.gpr];
    if (r.width == 32) {
        try w.line("  store i32 {f}, ptr %r_{s}, align 4", .{ v, name });
        return;
    }
    const cur = try loadGpr(w, r.gpr);
    const keep: i64 = if (r.width == 16) -65536 else if (r.high) -65281 else -256;
    const kept = try alu.binop(w, "and", 32, cur, .{ .konst = keep });
    const wide_t = w.tmp();
    try w.line("  %t{d} = zext {s} {f} to i32", .{ wide_t, alu.intTy(r.width), v });
    var part: Val = .{ .tmp = wide_t };
    if (r.high) part = try alu.binop(w, "shl", 32, part, .{ .konst = 8 });
    const merged = try alu.binop(w, "or", 32, kept, part);
    try w.line("  store i32 {f}, ptr %r_{s}, align 4", .{ merged, name });
}

/// An immediate as a constant of `width` bits. The encoded immediate is sign-extended from its
/// own size first, so `83 C0 FF` (add eax, -1) reads -1 whatever the decoder stored.
fn immVal(op: decode.PeOperand, width: u8) Val {
    var bits: u32 = op.size_bits;
    if (bits == 0 or bits > 64) bits = width;
    const shift: u6 = @intCast(64 - bits);
    const sx: i64 = @as(i64, @bitCast(op.imm << shift)) >> shift;
    return .{ .konst = wrapTo(sx, width) };
}

/// `v` as a signed value of `width` bits, wrapped the way the machine would hold it.
fn wrapTo(v: i64, width: u8) i64 {
    return switch (width) {
        8 => @as(i8, @truncate(v)),
        16 => @as(i16, @truncate(v)),
        32 => @as(i32, @truncate(v)),
        else => unreachable,
    };
}

/// `sext`/`zext` from `from` bits to `to` bits.
fn extend(w: *ir.Writer, signed: bool, from: u8, v: Val, to: u8) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = {s} {s} {f} to {s}", .{
        t, if (signed) "sext" else "zext", alu.intTy(from), v, alu.intTy(to),
    });
    return .{ .tmp = t };
}

/// Width in bits of a register or memory operand (8, 16 or 32).
fn widthOf(ctx: *Ctx, op: decode.PeOperand) Error!u8 {
    if (op.type == decode.operand_register) {
        const r = regRef(op.reg) orelse return ctx.refuse("register is not a general-purpose register");
        return r.width;
    }
    if (op.type == decode.operand_memory) {
        if (op.size_bits == 8 or op.size_bits == 16 or op.size_bits == 32) return @intCast(op.size_bits);
        return ctx.refuse("memory operand size is not supported yet");
    }
    return ctx.refuse("operand kind has no width");
}

/// A resolved operand: a register, a pointer into guest memory (a temporary `ptr`), or an
/// immediate that is read at whatever width the instruction uses.
const Loc = union(enum) {
    reg: RegRef,
    ptr: u32,
    imm: decode.PeOperand,
};

fn addrReg(ctx: *Ctx, zreg: u32) Error!Val {
    const r = regRef(zreg) orelse return ctx.refuse("address register is not supported");
    if (r.width != 32) return ctx.refuse("16-bit address registers are not supported yet");
    return loadGpr(ctx.w, r.gpr);
}

/// The 32-bit effective address base + index*scale + disp, computed with wrapping add and mul
/// and no flags. Always returns a temporary or a constant of i32. A ds:, es: or cs: prefix changes
/// nothing here: every memory operand is flat guest memory, and the Linux host's CS base is 0
/// (plan 06-07). The fs base is not part of it (`memAddress` adds it), so lea uses this directly.
fn effectiveAddress(ctx: *Ctx, op: decode.PeOperand) Error!Val {
    var acc: ?Val = null;
    if (op.mem_base != decode.register_none) acc = try addrReg(ctx, op.mem_base);
    if (op.mem_index != decode.register_none) {
        var idx = try addrReg(ctx, op.mem_index);
        if (op.mem_scale > 1) idx = try alu.binop(ctx.w, "mul", 32, idx, .{ .konst = @intCast(op.mem_scale) });
        acc = if (acc) |a| try alu.binop(ctx.w, "add", 32, a, idx) else idx;
    }
    const disp: i64 = @as(i32, @truncate(op.mem_disp));
    if (op.mem_has_disp != 0 and disp != 0) {
        acc = if (acc) |a|
            try alu.binop(ctx.w, "add", 32, a, .{ .konst = disp })
        else
            try alu.binop(ctx.w, "add", 32, .{ .konst = 0 }, .{ .konst = disp });
    } else if (acc == null) {
        acc = try alu.binop(ctx.w, "add", 32, .{ .konst = 0 }, .{ .konst = 0 });
    }
    return acc.?;
}

/// The 32-bit guest address a memory operand reads or writes: the effective address, plus the host's
/// `g_fs_base` for an fs: operand. gs: operands are refused by `refuse.check`.
fn memAddress(ctx: *Ctx, op: decode.PeOperand) Error!Val {
    const ea = try effectiveAddress(ctx, op);
    if (op.mem_segment != decode.register_fs) return ea;
    return alu.binop(ctx.w, "add", 32, try profile.emitFsBase(ctx.w), ea);
}

/// A pointer into guest memory at the 32-bit address `ea`: the address is zero-extended to
/// i64 and offset from the once-per-function `%mem` (research Pattern 2). The GEP has no
/// bounds attribute, and the access is align 1.
fn guestPtr(w: *ir.Writer, ea: Val) !u32 {
    const wide = w.tmp();
    try w.line("  %t{d} = zext i32 {f} to i64", .{ wide, ea });
    const p = w.tmp();
    try w.line("  %t{d} = getelementptr i8, ptr %mem, i64 %t{d}", .{ p, wide });
    return p;
}

fn resolve(ctx: *Ctx, op: decode.PeOperand) Error!Loc {
    if (op.type == decode.operand_register) {
        const r = regRef(op.reg) orelse return ctx.refuse("register is not a general-purpose register");
        return .{ .reg = r };
    }
    if (op.type == decode.operand_memory) {
        const ea = try memAddress(ctx, op);
        return .{ .ptr = try guestPtr(ctx.w, ea) };
    }
    if (op.type == decode.operand_immediate) return .{ .imm = op };
    return ctx.refuse("operand kind is not supported yet");
}

/// Read an operand as a `width`-bit value. Registers must already have that width.
fn readLoc(ctx: *Ctx, loc: Loc, width: u8) Error!Val {
    switch (loc) {
        .reg => |r| {
            if (r.width != width) return ctx.refuse("operand widths differ");
            return readReg(ctx.w, r);
        },
        .ptr => |p| {
            const t = ctx.w.tmp();
            try ctx.w.line("  %t{d} = load {s}, ptr %t{d}, align 1", .{ t, alu.intTy(width), p });
            return .{ .tmp = t };
        },
        .imm => |op| return immVal(op, width),
    }
}

fn writeLoc(ctx: *Ctx, loc: Loc, width: u8, v: Val) Error!void {
    switch (loc) {
        .reg => |r| {
            if (r.width != width) return ctx.refuse("operand widths differ");
            try writeReg(ctx.w, r, v);
        },
        .ptr => |p| try ctx.w.line("  store {s} {f}, ptr %t{d}, align 1", .{ alu.intTy(width), v, p }),
        .imm => return ctx.refuse("an immediate cannot be a destination"),
    }
}

/// ret pops the return address and, for `ret imm16`, the immediate too: esp = esp + 4 + imm16
/// (plain adds, no wrap flags; the immediate is unsigned, so it is masked to 16 bits).
fn lowerRet(ctx: *Ctx) Error!Step {
    if (ctx.opsize16) return ctx.refuse("16-bit ret is not supported yet");
    const extra = try retImmediate(ctx.insn);
    const old = try loadGpr(ctx.w, esp_index);
    const new = try alu.binop(ctx.w, "add", 32, old, .{ .konst = 4 + extra });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
    return .ret;
}

/// True for `call rel32`: the callee is the branch target, and the caller must check it is a start.
pub fn isDirectCall(insn: *const decode.Insn) bool {
    return std.mem.eql(u8, decode.mnemonic(insn), "call") and insn.has_branch_target != 0;
}

/// `call rel32` to a function start (profile.emitCall) or `call r/m32` through the dispatch lookup
/// (profile.emitIndirectCall). The indirect target is read before esp moves.
fn lowerCall(ctx: *Ctx) Error!Step {
    if (ctx.opsize16) return ctx.refuse("16-bit call is not supported yet");
    if (ctx.insn.has_branch_target != 0) {
        try profile.emitCall(ctx.w, ctx.func_va, ctx.insn.branch_target);
        return .next;
    }
    const t = try indirectValue(ctx);
    try profile.emitIndirectCall(ctx.w, ctx.func_va, t);
    return .next;
}

/// The 32-bit value of an indirect transfer's operand: a register, or a dword in guest memory.
fn indirectValue(ctx: *Ctx) Error!Val {
    const op = try ctx.operand(0);
    if (op.type == decode.operand_immediate) return ctx.refuse("indirect target is an immediate");
    const loc = try resolve(ctx, op);
    return readLoc(ctx, loc, 32);
}

/// The target value of an indirect `jmp` that is not a table switch (profile.emitIndirectTail).
pub fn indirectJumpTarget(w: *ir.Writer, va: u32, insn: *const decode.Insn, err: *std.Io.Writer, diag: *refuse.Diag) Error!Val {
    var ctx: Ctx = .{ .w = w, .va = va, .insn = insn, .err = err, .opsize16 = false, .diag = diag };
    return indirectValue(&ctx);
}

/// `jmp [table + idx*4]` with a resolved table (plan 05): read the target dword from guest memory
/// at run time, then switch over `targets` (profile.emitSwitch). The address wraps at 32 bits.
pub fn lowerSwitch(w: *ir.Writer, va: u32, insn: *const decode.Insn, targets: []const u32, err: *std.Io.Writer, diag: *refuse.Diag) Error!void {
    var ctx: Ctx = .{ .w = w, .va = va, .insn = insn, .err = err, .opsize16 = false, .diag = diag };
    const op = try ctx.operand(0);
    if (op.type != decode.operand_memory) return ctx.refuse("table switch needs a memory operand");
    const ea = try memAddress(&ctx, op);
    const p = try guestPtr(w, ea);
    const t = w.tmp();
    try w.line("  %t{d} = load i32, ptr %t{d}, align 1", .{ t, p });
    try profile.emitSwitch(w, .{ .tmp = t }, targets);
}

/// The unsigned 16-bit immediate of `ret imm16`, or 0 for a plain ret. The first immediate
/// operand is the one Zydis reports; hidden implicit operands (esp, eip) are skipped.
fn retImmediate(insn: *const decode.Insn) Error!i64 {
    var i: usize = 0;
    while (decode.operand(insn, i)) |op| : (i += 1) {
        if (op.type == decode.operand_immediate) return @intCast(op.imm & 0xFFFF);
    }
    return 0;
}

/// The mnemonic's condition code when it is a jcc (`j` plus a SETcc suffix: jz, jnle, jb ...).
/// `jmp`, `jecxz`, `jcxz` and the loop family are not jcc forms; see `branchCc`.
pub fn branchCc(mnem: []const u8) ?u4 {
    if (mnem.len < 2 or mnem[0] != 'j') return null;
    const suffix = mnem[1..];
    if (std.mem.eql(u8, suffix, "mp") or std.mem.eql(u8, suffix, "ecxz") or std.mem.eql(u8, suffix, "cxz")) return null;
    for (setcc_names) |e| {
        if (std.mem.eql(u8, e.name[3..], suffix)) return e.cc;
    }
    return null;
}

/// True for every conditional branch form this plan lowers: the 16 jcc forms, the loop family and
/// jecxz. `jmp` is unconditional and is not in this set.
pub fn isCondBranch(mnem: []const u8) bool {
    if (branchCc(mnem) != null) return true;
    return std.mem.eql(u8, mnem, "loop") or std.mem.eql(u8, mnem, "loope") or
        std.mem.eql(u8, mnem, "loopne") or std.mem.eql(u8, mnem, "jecxz");
}

/// Emit the i1 condition of a conditional branch (not the branch itself). jcc reads the flags.
/// The loop family first decrements ecx, stored with no flag change; jecxz reads ecx unchanged.
/// loope and loopne also test ZF; loopne tests !ZF.
pub fn lowerBranchCond(w: *ir.Writer, va: u32, insn: *const decode.Insn, err: *std.Io.Writer, diag: *refuse.Diag) Error!Val {
    const mnem = decode.mnemonic(insn);
    const ctx: Ctx = .{ .w = w, .va = va, .insn = insn, .err = err, .opsize16 = false, .diag = diag };
    if (branchCc(mnem)) |cc| return flags.cond(w, cc);
    if (std.mem.eql(u8, mnem, "jecxz")) {
        const ecx = try loadGpr(w, 1);
        const t = w.tmp();
        try w.line("  %t{d} = icmp eq i32 {f}, 0", .{ t, ecx });
        return .{ .tmp = t };
    }
    if (std.mem.eql(u8, mnem, "loop") or std.mem.eql(u8, mnem, "loope") or std.mem.eql(u8, mnem, "loopne")) {
        const ecx = try loadGpr(w, 1);
        const dec = try alu.binop(w, "sub", 32, ecx, .{ .konst = 1 });
        try w.line("  store i32 {f}, ptr %r_ecx, align 4", .{dec});
        const nz = w.tmp();
        try w.line("  %t{d} = icmp ne i32 {f}, 0", .{ nz, dec });
        if (std.mem.eql(u8, mnem, "loop")) return .{ .tmp = nz };
        const zf = try flags.load(w, .zf);
        const t = w.tmp();
        if (std.mem.eql(u8, mnem, "loope")) {
            try w.line("  %t{d} = and i1 %t{d}, {f}", .{ t, nz, zf });
        } else {
            const nzf = w.tmp();
            try w.line("  %t{d} = xor i1 {f}, true", .{ nzf, zf });
            try w.line("  %t{d} = and i1 %t{d}, %t{d}", .{ t, nz, nzf });
        }
        return .{ .tmp = t };
    }
    return ctx.refuseBare();
}

/// The comment line that starts an instruction in the IR: its VA and mnemonic.
pub fn noteInsn(w: *ir.Writer, va: u32, insn: *const decode.Insn) !void {
    var note_buf: [64]u8 = undefined;
    const note = std.fmt.bufPrint(&note_buf, "0x{X:0>8} {s}", .{ va, decode.mnemonic(insn) }) catch "";
    try w.comment(note);
}

/// The fixed selector of a segment register operand, or null when `op` is not one.
fn segmentOf(op: decode.PeOperand) ?u16 {
    if (op.type != decode.operand_register) return null;
    return refuse.selectorOf(op.reg);
}

fn lowerMov(ctx: *Ctx) Error!void {
    const dst_op = try ctx.operand(0);
    const src_op = try ctx.operand(1);
    // The segments are flat, so a write to es or ds is dropped (its memory source is still read) and a
    // read gives the constant selector. A register destination is zero-extended; memory takes 16 bits.
    if (segmentOf(dst_op) != null) {
        _ = try readLoc(ctx, try resolve(ctx, src_op), 16);
        return;
    }
    if (segmentOf(src_op)) |sel| {
        const sel_width: u8 = if (dst_op.type == decode.operand_register) try widthOf(ctx, dst_op) else 16;
        return writeLoc(ctx, try resolve(ctx, dst_op), sel_width, .{ .konst = sel });
    }
    const width = try widthOf(ctx, dst_op);
    const dst = try resolve(ctx, dst_op);
    const src = try resolve(ctx, src_op);
    const v = try readLoc(ctx, src, width);
    try writeLoc(ctx, dst, width, v);
}

/// les and lds: the offset goes into the register. The segments are flat, so the selector after it is
/// dropped, as `mov es, m16` drops it.
fn lowerLoadFar(ctx: *Ctx) Error!void {
    const dst_op = try ctx.operand(0);
    const width = try widthOf(ctx, dst_op);
    const v = try readLoc(ctx, try resolve(ctx, try ctx.operand(1)), width);
    try writeLoc(ctx, try resolve(ctx, dst_op), width, v);
}

/// movzx and movsx: widen an 8- or 16-bit source into the destination width.
fn lowerExtend(ctx: *Ctx, signed: bool) Error!void {
    const dst_op = try ctx.operand(0);
    const src_op = try ctx.operand(1);
    const dw = try widthOf(ctx, dst_op);
    const sw = try widthOf(ctx, src_op);
    if (sw >= dw) return ctx.refuse("extension must widen its operand");
    const dst = try resolve(ctx, dst_op);
    const src = try resolve(ctx, src_op);
    const v = try readLoc(ctx, src, sw);
    const wide = try extend(ctx.w, signed, sw, v, dw);
    try writeLoc(ctx, dst, dw, wide);
}

/// lea r32, m: the effective address goes into the register; no memory access, no flags.
fn lowerLea(ctx: *Ctx) Error!void {
    const dst_op = try ctx.operand(0);
    const src_op = try ctx.operand(1);
    if (dst_op.type != decode.operand_register) return ctx.refuse("lea needs a register destination");
    if (src_op.type != decode.operand_memory) return ctx.refuse("lea needs a memory operand");
    const r = regRef(dst_op.reg) orelse return ctx.refuse("register is not a general-purpose register");
    if (r.width != 32) return ctx.refuse("lea into a 16-bit or 8-bit register is not supported yet");
    const ea = try effectiveAddress(ctx, src_op);
    try writeReg(ctx.w, r, ea);
}

/// xchg, in the general and the short (eax, reg) forms alike: read both, then write both.
fn lowerXchg(ctx: *Ctx) Error!void {
    const op0 = try ctx.operand(0);
    const op1 = try ctx.operand(1);
    const width = try widthOf(ctx, op0);
    if ((try widthOf(ctx, op1)) != width) return ctx.refuse("operand widths differ");
    const a = try resolve(ctx, op0);
    const b = try resolve(ctx, op1);
    const va = try readLoc(ctx, a, width);
    const vb = try readLoc(ctx, b, width);
    try writeLoc(ctx, a, width, vb);
    try writeLoc(ctx, b, width, va);
}

/// push r32, push m32, push imm (sign-extended to 32 bits). The source is read before esp
/// moves, so `push esp` pushes the old value and a memory source uses the old esp.
fn lowerPush(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit push is not supported yet");
    const op = try ctx.operand(0);
    if (segmentOf(op)) |sel| return pushValue(ctx, .{ .konst = sel });
    const src = try resolve(ctx, op);
    var v: Val = undefined;
    switch (src) {
        .reg => |r| {
            if (r.width != 32) return ctx.refuse("16-bit push is not supported yet");
            v = try readReg(ctx.w, r);
        },
        .imm => v = immVal(op, 32),
        .ptr => |p| {
            const t = ctx.w.tmp();
            try ctx.w.line("  %t{d} = load i32, ptr %t{d}, align 1", .{ t, p });
            v = .{ .tmp = t };
        },
    }
    const old = try loadGpr(ctx.w, esp_index);
    const new = try alu.binop(ctx.w, "sub", 32, old, .{ .konst = 4 });
    const slot = try guestPtr(ctx.w, new);
    try ctx.w.line("  store i32 {f}, ptr %t{d}, align 1", .{ v, slot });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
}

/// pop r32, pop m32. The value comes from the old esp; esp moves up by 4; then the destination
/// is written. A memory destination computes its address after esp moved (Intel SDM), and a
/// register destination written last makes `pop esp` end with the popped value.
fn lowerPop(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit pop is not supported yet");
    const op = try ctx.operand(0);
    if (segmentOf(op) != null) {
        _ = try popValue(ctx);
        return;
    }
    const old = try loadGpr(ctx.w, esp_index);
    const from = try guestPtr(ctx.w, old);
    const t = ctx.w.tmp();
    try ctx.w.line("  %t{d} = load i32, ptr %t{d}, align 1", .{ t, from });
    const v: Val = .{ .tmp = t };
    const new = try alu.binop(ctx.w, "add", 32, old, .{ .konst = 4 });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
    const dst = try resolve(ctx, op);
    try writeLoc(ctx, dst, 32, v);
}

/// setcc r/m8: the flag condition as 0 or 1 in the byte.
fn lowerSetcc(ctx: *Ctx, cc: u4) Error!void {
    const op = try ctx.operand(0);
    if ((try widthOf(ctx, op)) != 8) return ctx.refuse("setcc needs an 8-bit operand");
    const dst = try resolve(ctx, op);
    const bit = try flags.cond(ctx.w, cc);
    const byte = try alu.zextI1(ctx.w, bit, 8);
    try writeLoc(ctx, dst, 8, byte);
}

/// shl, shr, sar, rol, ror, rcl, rcr: the destination is read and written at its own width, and the
/// count is the immediate, the constant 1 (a one-operand form), or cl.
fn lowerShift(ctx: *Ctx, op: shifts.Op) Error!void {
    const dst_op = try ctx.operand(0);
    const width = try widthOf(ctx, dst_op);
    const dst = try resolve(ctx, dst_op);
    const x = try readLoc(ctx, dst, width);
    const count = try shiftCount(ctx);
    const r = try shifts.lower(ctx.w, op, width, x, count);
    try writeLoc(ctx, dst, width, r);
}

/// The raw count as an i32: an immediate (its low byte, which the shift masks again), the constant
/// 1 when the form has no count operand, or cl zero-extended.
fn shiftCount(ctx: *Ctx) Error!Val {
    if (ctx.insn.operand_count_visible < 2) return .{ .konst = 1 };
    const op = try ctx.operand(1);
    if (op.type == decode.operand_immediate) return .{ .konst = @intCast(op.imm & 0xFF) };
    if (op.type != decode.operand_register) return ctx.refuse("shift count must be cl or an immediate");
    const r = regRef(op.reg) orelse return ctx.refuse("shift count register is not supported");
    if (r.width != 8 or r.gpr != 1 or r.high) return ctx.refuse("shift count must be cl or an immediate");
    const c8 = try readReg(ctx.w, r);
    const t = ctx.w.tmp();
    try ctx.w.line("  %t{d} = zext i8 {f} to i32", .{ t, c8 });
    return .{ .tmp = t };
}

/// mul and imul with one operand. The source is the visible operand; the accumulator is al, ax or
/// eax at the source's width. The product goes to ax (8-bit) or to dx:ax and edx:eax.
fn lowerMulOne(ctx: *Ctx, signed: bool) Error!void {
    const src_op = try ctx.operand(0);
    const width = try widthOf(ctx, src_op);
    const b = try readLoc(ctx, try resolve(ctx, src_op), width);
    const a = try readReg(ctx.w, .{ .gpr = 0, .width = width });
    const p = if (signed)
        try muldiv.mulSigned(ctx.w, width, a, b)
    else
        try muldiv.mulUnsigned(ctx.w, width, a, b);
    switch (width) {
        8 => {
            const hi16 = try extend(ctx.w, false, 8, p.hi, 16);
            const high = try alu.binop(ctx.w, "shl", 16, hi16, .{ .konst = 8 });
            const lo16 = try extend(ctx.w, false, 8, p.lo, 16);
            try writeReg(ctx.w, .{ .gpr = 0, .width = 16 }, try alu.binop(ctx.w, "or", 16, high, lo16));
        },
        16 => {
            try writeReg(ctx.w, .{ .gpr = 0, .width = 16 }, p.lo);
            try writeReg(ctx.w, .{ .gpr = 2, .width = 16 }, p.hi);
        },
        32 => {
            try writeReg(ctx.w, .{ .gpr = 0, .width = 32 }, p.lo);
            try writeReg(ctx.w, .{ .gpr = 2, .width = 32 }, p.hi);
        },
        else => unreachable,
    }
}

/// imul in its three forms: one operand (the accumulator form), two operands (dst = dst * src),
/// and three operands (dst = src * immediate). The result is truncated to the destination width.
fn lowerImul(ctx: *Ctx) Error!void {
    const visible = ctx.insn.operand_count_visible;
    if (visible == 1) return lowerMulOne(ctx, true);
    const dst_op = try ctx.operand(0);
    const width = try widthOf(ctx, dst_op);
    if (width == 8) return ctx.refuse("8-bit two-operand imul does not exist");
    const dst = try resolve(ctx, dst_op);
    var a: Val = undefined;
    var b: Val = undefined;
    if (visible == 2) {
        a = try readLoc(ctx, dst, width);
        b = try readLoc(ctx, try resolve(ctx, try ctx.operand(1)), width);
    } else if (visible == 3) {
        a = try readLoc(ctx, try resolve(ctx, try ctx.operand(1)), width);
        const imm_op = try ctx.operand(2);
        if (imm_op.type != decode.operand_immediate) return ctx.refuse("three-operand imul needs an immediate");
        b = immVal(imm_op, width);
    } else return ctx.refuseBare();
    const r = try muldiv.imulTrunc(ctx.w, width, a, b);
    try writeLoc(ctx, dst, width, r);
}

/// div and idiv with a 32-bit source: edx:eax divided by the source, the quotient to eax and the
/// remainder to edx. The 8- and 16-bit forms are refused by name (plan 04-06: deferred).
fn lowerDiv(ctx: *Ctx, signed: bool) Error!void {
    const src_op = try ctx.operand(0);
    if ((try widthOf(ctx, src_op)) != 32) return ctx.refuse("8- and 16-bit divide (Phase 4 deferred)");
    const d = try readLoc(ctx, try resolve(ctx, src_op), 32);
    const eax = try readReg(ctx.w, .{ .gpr = 0, .width = 32 });
    const edx = try readReg(ctx.w, .{ .gpr = 2, .width = 32 });
    const qr = try muldiv.divide32(ctx.w, signed, edx, eax, d);
    try writeReg(ctx.w, .{ .gpr = 0, .width = 32 }, qr.q);
    try writeReg(ctx.w, .{ .gpr = 2, .width = 32 }, qr.r);
}

/// cwd (dx = sign of ax), cdq (edx = sign of eax), cwde (eax = sign-extended ax) and cbw (ax =
/// sign-extended al). None writes a flag.
fn lowerSignExt(ctx: *Ctx, mnem: []const u8) Error!void {
    if (std.mem.eql(u8, mnem, "cwd")) {
        const ax = try readReg(ctx.w, .{ .gpr = 0, .width = 16 });
        try writeReg(ctx.w, .{ .gpr = 2, .width = 16 }, try alu.binop(ctx.w, "ashr", 16, ax, .{ .konst = 15 }));
    } else if (std.mem.eql(u8, mnem, "cdq")) {
        const eax = try readReg(ctx.w, .{ .gpr = 0, .width = 32 });
        try writeReg(ctx.w, .{ .gpr = 2, .width = 32 }, try alu.binop(ctx.w, "ashr", 32, eax, .{ .konst = 31 }));
    } else if (std.mem.eql(u8, mnem, "cwde")) {
        const ax = try readReg(ctx.w, .{ .gpr = 0, .width = 16 });
        try writeReg(ctx.w, .{ .gpr = 0, .width = 32 }, try extend(ctx.w, true, 16, ax, 32));
    } else {
        const al = try readReg(ctx.w, .{ .gpr = 0, .width = 8 });
        try writeReg(ctx.w, .{ .gpr = 0, .width = 16 }, try extend(ctx.w, true, 8, al, 16));
    }
}

/// A 32-bit push: esp moves down 4, then the value is stored at the new esp (as `lowerPush` does).
fn pushValue(ctx: *Ctx, v: Val) Error!void {
    const old = try loadGpr(ctx.w, esp_index);
    const new = try alu.binop(ctx.w, "sub", 32, old, .{ .konst = 4 });
    const slot = try guestPtr(ctx.w, new);
    try ctx.w.line("  store i32 {f}, ptr %t{d}, align 1", .{ v, slot });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
}

/// A 32-bit pop: the value is read at the old esp, then esp moves up 4. Returns the value.
fn popValue(ctx: *Ctx) Error!Val {
    const old = try loadGpr(ctx.w, esp_index);
    const from = try guestPtr(ctx.w, old);
    const t = ctx.w.tmp();
    try ctx.w.line("  %t{d} = load i32, ptr %t{d}, align 1", .{ t, from });
    const new = try alu.binop(ctx.w, "add", 32, old, .{ .konst = 4 });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
    return .{ .tmp = t };
}

/// pushfd: the packed flags with DF at bit 10 and the fixed bits, pushed as one dword.
fn lowerPushfd(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit pushf is not supported yet");
    try pushValue(ctx, try flags.packWordDf(ctx.w));
}

/// popfd: the dword at esp sets the status flags and DF; the fixed bits and the rest are ignored.
fn lowerPopfd(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit popf is not supported yet");
    const v = try popValue(ctx);
    try flags.unpackWord(ctx.w, v);
}

/// The address of a dword at `base + off`, as a guest pointer.
fn slotAt(w: *ir.Writer, base: Val, off: i64) !u32 {
    if (off == 0) return guestPtr(w, base);
    return guestPtr(w, try alu.binop(w, "add", 32, base, .{ .konst = off }));
}

/// The offset of each register in a pushad frame, indexed by encoding (eax = 0 ... edi = 7): edi is
/// lowest, eax highest (Intel SDM pushad order). The esp slot holds the value before the push.
const pushad_offsets = [8]i64{ 28, 24, 20, 16, 12, 8, 4, 0 };

/// pushad: eight dwords below esp, the original esp included, and esp moves down 32. Every
/// register is read before esp moves.
fn lowerPushad(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit pushad is not supported yet");
    var vals: [8]Val = undefined;
    for (0..8) |i| vals[i] = try loadGpr(ctx.w, @intCast(i));
    const old = vals[esp_index];
    const new = try alu.binop(ctx.w, "sub", 32, old, .{ .konst = 32 });
    for (0..8) |i| {
        const slot = try slotAt(ctx.w, new, pushad_offsets[i]);
        try ctx.w.line("  store i32 {f}, ptr %t{d}, align 1", .{ vals[i], slot });
    }
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
}

/// popad: edi, esi, ebp, the skipped esp slot, then ebx, edx, ecx and eax, each read at the old esp
/// plus its offset. esp ends 32 higher; the popped esp value is discarded.
fn lowerPopad(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit popa is not supported yet");
    const old = try loadGpr(ctx.w, esp_index);
    for (0..8) |i| {
        if (i == esp_index) continue;
        const from = try slotAt(ctx.w, old, pushad_offsets[i]);
        const t = ctx.w.tmp();
        try ctx.w.line("  %t{d} = load i32, ptr %t{d}, align 1", .{ t, from });
        try writeReg(ctx.w, .{ .gpr = @intCast(i), .width = 32 }, .{ .tmp = t });
    }
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{try alu.binop(ctx.w, "add", 32, old, .{ .konst = 32 })});
}

/// lahf: AH = SF ZF 0 AF 0 PF 1 CF, from bit 7 down to bit 0. Bit 1 is always one.
fn lowerLahf(ctx: *Ctx) Error!void {
    const Bit = struct { f: flags.Flag, shift: u8 };
    const bits = [_]Bit{ .{ .f = .cf, .shift = 0 }, .{ .f = .pf, .shift = 2 }, .{ .f = .af, .shift = 4 }, .{ .f = .zf, .shift = 6 }, .{ .f = .sf, .shift = 7 } };
    var acc: Val = .{ .konst = 2 };
    for (bits) |b| {
        const z = try alu.zextI1(ctx.w, try flags.load(ctx.w, b.f), 8);
        const term = if (b.shift == 0) z else try alu.binop(ctx.w, "shl", 8, z, .{ .konst = b.shift });
        acc = try alu.binop(ctx.w, "or", 8, acc, term);
    }
    try writeReg(ctx.w, .{ .gpr = 0, .width = 8, .high = true }, acc);
}

/// sahf: SF ZF AF PF and CF from AH bits 7, 6, 4, 2 and 0. OF and the rest are unchanged.
fn lowerSahf(ctx: *Ctx) Error!void {
    const ah = try readReg(ctx.w, .{ .gpr = 0, .width = 8, .high = true });
    const Bit = struct { f: flags.Flag, bit: u3 };
    const bits = [_]Bit{ .{ .f = .cf, .bit = 0 }, .{ .f = .pf, .bit = 2 }, .{ .f = .af, .bit = 4 }, .{ .f = .zf, .bit = 6 }, .{ .f = .sf, .bit = 7 } };
    for (bits) |b| {
        const masked = try alu.binop(ctx.w, "and", 8, ah, .{ .konst = @as(i64, 1) << b.bit });
        const t = ctx.w.tmp();
        try ctx.w.line("  %t{d} = icmp ne i8 {f}, 0", .{ t, masked });
        try flags.store(ctx.w, b.f, .{ .tmp = t });
    }
}

/// clc, stc, cmc, cld and std: each writes its one flag and nothing else.
const FlagOp = enum { clc, stc, cmc, cld, std };

fn flagOpOf(mnem: []const u8) ?FlagOp {
    const names = [_]struct { n: []const u8, op: FlagOp }{
        .{ .n = "clc", .op = .clc }, .{ .n = "stc", .op = .stc }, .{ .n = "cmc", .op = .cmc },
        .{ .n = "cld", .op = .cld }, .{ .n = "std", .op = .std },
    };
    for (names) |e| {
        if (std.mem.eql(u8, e.n, mnem)) return e.op;
    }
    return null;
}

fn lowerFlagOp(ctx: *Ctx, op: FlagOp) Error!void {
    switch (op) {
        .clc => try flags.store(ctx.w, .cf, .{ .konst = 0 }),
        .stc => try flags.store(ctx.w, .cf, .{ .konst = 1 }),
        .cmc => {
            const c = try flags.load(ctx.w, .cf);
            const t = ctx.w.tmp();
            try ctx.w.line("  %t{d} = xor i1 {f}, true", .{ t, c });
            try flags.store(ctx.w, .cf, .{ .tmp = t });
        },
        .cld => try flags.storeDf(ctx.w, .{ .konst = 0 }),
        .std => try flags.storeDf(ctx.w, .{ .konst = 1 }),
    }
}

/// leave: esp = ebp, then pop ebp. The old ebp is read first, and esp ends 4 above it.
fn lowerLeave(ctx: *Ctx) Error!void {
    const old = try loadGpr(ctx.w, 5);
    const from = try guestPtr(ctx.w, old);
    const t = ctx.w.tmp();
    try ctx.w.line("  %t{d} = load i32, ptr %t{d}, align 1", .{ t, from });
    const new = try alu.binop(ctx.w, "add", 32, old, .{ .konst = 4 });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
    try ctx.w.line("  store i32 %t{d}, ptr %r_ebp, align 4", .{t});
}

/// enter imm16, 0 (plan 06-08b, D-19): push ebp; ebp = esp; esp -= imm16. The push is the 32-bit
/// push, so esp is down 4 when ebp is stored. enter writes no status flag. A nonzero level is
/// refused by `refuse.check` before this runs; the check here fails closed for the same reason.
fn lowerEnter(ctx: *Ctx) Error!void {
    if (ctx.opsize16) return ctx.refuse("16-bit enter is not supported yet");
    const level = refuse.enterNesting(ctx.insn) orelse return ctx.refuse(refuse.reason_enter_nesting);
    if (level != 0) return ctx.refuse(refuse.reason_enter_nesting);
    const size = try retImmediate(ctx.insn);
    const ebp = try loadGpr(ctx.w, 5);
    try pushValue(ctx, ebp);
    const frame = try loadGpr(ctx.w, esp_index);
    try ctx.w.line("  store i32 {f}, ptr %r_ebp, align 4", .{frame});
    const new = try alu.binop(ctx.w, "sub", 32, frame, .{ .konst = size });
    try ctx.w.line("  store i32 {f}, ptr %r_esp, align 4", .{new});
}

/// add, adc, sub, sbb, cmp, neg, inc, dec, and, or, xor, test, not: one or two operands. Reads
/// the operands at the destination's width, lowers the operation, and writes the destination
/// unless the operation is cmp or test.
fn lowerAlu(ctx: *Ctx, op: alu.Op) Error!void {
    const dst_op = try ctx.operand(0);
    const width = try widthOf(ctx, dst_op);
    const dst = try resolve(ctx, dst_op);
    const a = try readLoc(ctx, dst, width);
    var b: Val = .{ .konst = 0 };
    if (ctx.insn.operand_count_visible >= 2) {
        const src_op = try ctx.operand(1);
        const src = try resolve(ctx, src_op);
        b = try readLoc(ctx, src, width);
    }
    const r = try alu.lower(ctx.w, op, width, a, b);
    if (alu.writesDest(op)) try writeLoc(ctx, dst, width, r);
}

test "x86: 8-bit divide is refused by name (Phase 4 deferred)" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    var err_buf = std.Io.Writer.Allocating.init(testing.allocator);
    defer err_buf.deinit();
    const bytes = [_]u8{ 0xF6, 0xF1 }; // div cl
    const d = decode.decodeOne(&bytes, 0x00401000);
    try testing.expect(d.ok);
    var diag: refuse.Diag = .{};
    try testing.expectError(error.Refused, lowerInsn(&w, 0x00401000, 0x00401000, &bytes, &d.insn, &err_buf.writer, &diag));
    try testing.expect(std.mem.indexOf(u8, err_buf.written(), "8- and 16-bit divide (Phase 4 deferred)") != null);
    try testing.expectEqual(@as(u32, 0x00401000), diag.va);
    try testing.expectEqualStrings("8- and 16-bit divide (Phase 4 deferred)", diag.reason);
}

test "x86: a store of fs or gs writes the fixed selector" {
    const rows = [_]struct { bytes: []const u8, store: []const u8 }{
        .{ .bytes = &.{ 0x8C, 0x60, 0x26 }, .store = "store i16 83, ptr" }, // mov [eax+0x26], fs
        .{ .bytes = &.{ 0x66, 0x8C, 0x68, 0x28 }, .store = "store i16 43, ptr" }, // mov [eax+0x28], gs
        .{ .bytes = &.{ 0x0F, 0xA0 }, .store = "store i32 83, ptr" }, // push fs
    };
    for (rows) |row| {
        var w = ir.Writer.init(testing.allocator);
        defer w.deinit();
        var err_buf = std.Io.Writer.Allocating.init(testing.allocator);
        defer err_buf.deinit();
        const d = decode.decodeOne(row.bytes, 0x00401000);
        try testing.expect(d.ok);
        var diag: refuse.Diag = .{};
        _ = try lowerInsn(&w, 0x00401000, 0x00401000, row.bytes, &d.insn, &err_buf.writer, &diag);
        try testing.expect(std.mem.indexOf(u8, w.text(), row.store) != null);
    }
}

test "x86: enter with a nonzero nesting level is refused by name (D-19)" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    var err_buf = std.Io.Writer.Allocating.init(testing.allocator);
    defer err_buf.deinit();
    const bytes = [_]u8{ 0xC8, 0x08, 0x00, 0x01 }; // enter 8, 1
    const d = decode.decodeOne(&bytes, 0x00401000);
    try testing.expect(d.ok);
    var diag: refuse.Diag = .{};
    try testing.expectError(error.Refused, lowerInsn(&w, 0x00401000, 0x00401000, &bytes, &d.insn, &err_buf.writer, &diag));
    try testing.expect(std.mem.indexOf(u8, err_buf.written(), "unsupported enter: enter with nesting level above 0 (not lifted)\n") != null);
    try testing.expectEqualStrings(refuse.reason_enter_nesting, diag.reason);
}

test "x86: enter 8, 0 lowers to push ebp, ebp = esp, esp -= 8" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    var err_buf = std.Io.Writer.Allocating.init(testing.allocator);
    defer err_buf.deinit();
    const bytes = [_]u8{ 0xC8, 0x08, 0x00, 0x00 }; // enter 8, 0
    const d = decode.decodeOne(&bytes, 0x00401000);
    try testing.expect(d.ok);
    var diag: refuse.Diag = .{};
    const step = try lowerInsn(&w, 0x00401000, 0x00401000, &bytes, &d.insn, &err_buf.writer, &diag);
    try testing.expectEqual(Step.next, step);
    // push: esp - 4 (stored to esp), ebp stored at the new esp; then ebp = esp, and esp = esp - 8.
    const text = w.text();
    // Four stores: the push's guest slot, the push's esp, the frame's ebp, and the final esp.
    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, text, "store i32 "));
    // Loads and stores both name the register: ebp is loaded once (the value pushed) and stored once;
    // esp is loaded twice (the push, the frame) and stored twice.
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, text, "ptr %r_ebp, align 4"));
    try testing.expectEqual(@as(usize, 4), std.mem.count(u8, text, "ptr %r_esp, align 4"));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, text, "= sub i32 "));
    try testing.expect(std.mem.indexOf(u8, text, ", 4\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, ", 8\n") != null);
}

test "x86 register names map to encoding index and width" {
    const al = regRef(1).?;
    try testing.expectEqual(@as(u3, 0), al.gpr);
    try testing.expectEqual(@as(u8, 8), al.width);
    try testing.expect(!al.high);
    const ah = regRef(5).?;
    try testing.expectEqual(@as(u3, 0), ah.gpr);
    try testing.expect(ah.high);
    const bh = regRef(8).?;
    try testing.expectEqual(@as(u3, 3), bh.gpr);
    try testing.expect(bh.high);
    const ax = regRef(21).?;
    try testing.expectEqual(@as(u8, 16), ax.width);
    const edi = regRef(44).?;
    try testing.expectEqual(@as(u3, 7), edi.gpr);
    try testing.expectEqual(@as(u8, 32), edi.width);
    try testing.expect(regRef(0) == null);
    try testing.expect(regRef(9) == null); // spl: needs a REX prefix
}

test "setcc names cover all 16 condition codes and their aliases" {
    var seen: [16]bool = @splat(false);
    for (setcc_names) |e| seen[e.cc] = true;
    for (seen) |s| try testing.expect(s);
    try testing.expectEqual(@as(?u4, 4), setccCode("sete"));
    try testing.expectEqual(@as(?u4, 4), setccCode("setz"));
    try testing.expectEqual(@as(?u4, 12), setccCode("setl"));
    try testing.expectEqual(@as(?u4, null), setccCode("setx"));
}

test "prefixes: only the operand-size prefix is read from the bytes; the rest are left to the decoder attributes" {
    try testing.expect(scanPrefixes(&.{ 0x66, 0xB8 }).opsize16);
    try testing.expect(!scanPrefixes(&.{ 0x3E, 0x8B }).opsize16);
    try testing.expect(!scanPrefixes(&.{ 0xF0, 0x01 }).opsize16);
    try testing.expect(!scanPrefixes(&.{ 0xF3, 0xA5 }).opsize16);
    // The byte scan stops at the opcode, so a prefix byte inside the operand is not read.
    try testing.expect(!scanPrefixes(&.{ 0xB8, 0x66 }).opsize16);
}

test "decoder sign-extends the imm8 of add eax, -1 (83 C0 FF) into the 64-bit imm field" {
    // Measured: size_bits 8, imm 0xffffffffffffffff. immVal also sign-extends from the encoded
    // size, so the lowering does not depend on this; the assertion pins what the decoder does.
    const r = decode.decodeOne(&.{ 0x83, 0xC0, 0xFF }, 0x00401000);
    try testing.expect(r.ok);
    const op = decode.operand(&r.insn, 1).?;
    try testing.expectEqual(@as(u32, 8), op.size_bits);
    try testing.expectEqual(@as(u64, 0xFFFFFFFFFFFFFFFF), op.imm);
}

test "immediates are sign-extended from their encoded size" {
    // imm8 0xFF in an add r/m32 form is -1 at 32 bits, whatever the decoder stored in imm.
    const op8: decode.PeOperand = std.mem.zeroes(decode.PeOperand);
    var op = op8;
    op.type = decode.operand_immediate;
    op.size_bits = 8;
    op.imm = 0xFF;
    try testing.expectEqual(@as(i64, -1), immVal(op, 32).konst);
    op.imm = 0xFFFFFFFFFFFFFFFF;
    try testing.expectEqual(@as(i64, -1), immVal(op, 32).konst);
    op.size_bits = 8;
    op.imm = 0x7f;
    try testing.expectEqual(@as(i64, 127), immVal(op, 8).konst);
    op.size_bits = 8;
    op.imm = 0x80;
    try testing.expectEqual(@as(i64, -128), immVal(op, 8).konst);
}

test "branch mnemonics: jcc maps to its condition code, jmp and call are not conditional, the loop family is" {
    try testing.expectEqual(@as(?u4, 4), branchCc("jz"));
    try testing.expectEqual(@as(?u4, 4), branchCc("je"));
    try testing.expectEqual(@as(?u4, 15), branchCc("jnle"));
    try testing.expectEqual(@as(?u4, 0), branchCc("jo"));
    try testing.expectEqual(@as(?u4, null), branchCc("jmp"));
    try testing.expectEqual(@as(?u4, null), branchCc("jecxz"));
    try testing.expectEqual(@as(?u4, null), branchCc("call"));
    try testing.expect(isCondBranch("jg"));
    try testing.expect(isCondBranch("loopne"));
    try testing.expect(isCondBranch("jecxz"));
    try testing.expect(!isCondBranch("jmp"));
    try testing.expect(!isCondBranch("ret"));
}
