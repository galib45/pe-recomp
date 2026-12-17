const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const flags = @import("flags.zig");
const alu = @import("alu.zig");
const decode = @import("../x86/decode.zig");
const Val = ir.Val;

/// String instructions (LIFT-01, plan 04-07 task 2). Each iteration is one element: one load and
/// one store (or one compare), then the pointers move by the element size, backwards when DF is
/// set. A `rep` form is a loop of such elements in IR blocks, so an overlapping copy reads what the
/// previous element wrote, as the CPU does, and no bulk-copy intrinsic is used.
pub const Kind = enum { movs, stos, lods, scas, cmps };

/// One string form: its kind and its element width in bits (8, 16 or 32).
pub const Form = struct {
    kind: Kind,
    width: u8,
};

const stems = [_]struct { stem: []const u8, kind: Kind }{
    .{ .stem = "movs", .kind = .movs },
    .{ .stem = "stos", .kind = .stos },
    .{ .stem = "lods", .kind = .lods },
    .{ .stem = "scas", .kind = .scas },
    .{ .stem = "cmps", .kind = .cmps },
};

/// The string form of a mnemonic (movsb, movsw, movsd, stosb, ... cmpsd), or null. The last letter is
/// the element width: b is 8 bits, w 16 and d 32. The caller checks the ISA set, because `movsd`
/// and `cmpsd` are also SSE2 mnemonics with different operands.
pub fn formOf(mnem: []const u8) ?Form {
    if (mnem.len != 5) return null;
    for (stems) |s| {
        if (!std.mem.startsWith(u8, mnem, s.stem)) continue;
        const width: u8 = switch (mnem[4]) {
            'b' => 8,
            'w' => 16,
            'd' => 32,
            else => return null,
        };
        return .{ .kind = s.kind, .width = width };
    }
    return null;
}

/// True when Zydis puts the instruction in an integer ISA set. Zydis reports the string forms as
/// I386 (movsd, measured on plan 04-07) and as I86 in other tables; the SSE2 `movsd` and `cmpsd`
/// carry SSE2 and are not string forms here.
pub fn hasIntegerIsa(insn: *const decode.Insn) bool {
    const isa = decode.isaName(insn);
    return std.mem.eql(u8, isa, "I386") or std.mem.eql(u8, isa, "I86");
}

/// Read a 32-bit register alloca (`%r_<name>`).
fn loadReg(w: *ir.Writer, name: []const u8) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = load i32, ptr %r_{s}, align 4", .{ t, name });
    return .{ .tmp = t };
}

/// Write a 32-bit register alloca.
fn storeReg(w: *ir.Writer, name: []const u8, v: Val) !void {
    try w.line("  store i32 {f}, ptr %r_{s}, align 4", .{ v, name });
}

/// A pointer into guest memory at the 32-bit address `ea`: zero-extended and offset from `%mem`, the
/// same addressing as x86.zig's guestPtr. The access is align 1.
fn guestPtr(w: *ir.Writer, ea: Val) !u32 {
    const wide = w.tmp();
    try w.line("  %t{d} = zext i32 {f} to i64", .{ wide, ea });
    const p = w.tmp();
    try w.line("  %t{d} = getelementptr i8, ptr %mem, i64 %t{d}", .{ p, wide });
    return p;
}

/// Load an element of `width` bits from the guest pointer `p`.
fn loadMem(w: *ir.Writer, width: u8, p: u32) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = load {s}, ptr %t{d}, align 1", .{ t, alu.intTy(width), p });
    return .{ .tmp = t };
}

/// Store an element of `width` bits to the guest pointer `p`.
fn storeMem(w: *ir.Writer, width: u8, v: Val, p: u32) !void {
    try w.line("  store {s} {f}, ptr %t{d}, align 1", .{ alu.intTy(width), v, p });
}

/// The accumulator's low `width` bits: al, ax or eax.
fn accumulator(w: *ir.Writer, width: u8) !Val {
    const full = try loadReg(w, "eax");
    if (width == 32) return full;
    const t = w.tmp();
    try w.line("  %t{d} = trunc i32 {f} to {s}", .{ t, full, alu.intTy(width) });
    return .{ .tmp = t };
}

/// Write the accumulator's low `width` bits. A byte or word write keeps the other bits of eax,
/// as a register write does (x86.zig's writeReg).
fn putAccumulator(w: *ir.Writer, width: u8, v: Val) !void {
    if (width == 32) {
        try storeReg(w, "eax", v);
        return;
    }
    const cur = try loadReg(w, "eax");
    const keep_mask: i64 = if (width == 8) -256 else -65536;
    const kept = try alu.binop(w, "and", 32, cur, .{ .konst = keep_mask });
    const wide = w.tmp();
    try w.line("  %t{d} = zext {s} {f} to i32", .{ wide, alu.intTy(width), v });
    const merged = try alu.binop(w, "or", 32, kept, .{ .tmp = wide });
    try storeReg(w, "eax", merged);
}

/// DF's step for one element: +size when DF is clear, -size when DF is set.
fn step(w: *ir.Writer, width: u8) !Val {
    const size: i64 = width / 8;
    const df = try flags.loadDf(w);
    const t = w.tmp();
    try w.line("  %t{d} = select i1 {f}, i32 {d}, i32 {d}", .{ t, df, -size, size });
    return .{ .tmp = t };
}

/// reg = reg + delta, both 32 bits, with no wrap flags (an address wraps at 32 bits).
fn advance(w: *ir.Writer, name: []const u8, delta: Val) !void {
    const cur = try loadReg(w, name);
    const next = try alu.binop(w, "add", 32, cur, delta);
    try storeReg(w, name, next);
}

/// One element: the access, the compare where the form has one, and the pointer moves.
fn element(w: *ir.Writer, form: Form) !void {
    const width = form.width;
    switch (form.kind) {
        .movs => {
            const v = try loadMem(w, width, try guestPtr(w, try loadReg(w, "esi")));
            try storeMem(w, width, v, try guestPtr(w, try loadReg(w, "edi")));
            const d = try step(w, width);
            try advance(w, "esi", d);
            try advance(w, "edi", d);
        },
        .stos => {
            const acc = try accumulator(w, width);
            try storeMem(w, width, acc, try guestPtr(w, try loadReg(w, "edi")));
            try advance(w, "edi", try step(w, width));
        },
        .lods => {
            const v = try loadMem(w, width, try guestPtr(w, try loadReg(w, "esi")));
            try putAccumulator(w, width, v);
            try advance(w, "esi", try step(w, width));
        },
        .scas => {
            // The accumulator minus the element, with the flags of a compare (`cmp al, [edi]`).
            const acc = try accumulator(w, width);
            const mem = try loadMem(w, width, try guestPtr(w, try loadReg(w, "edi")));
            _ = try alu.lower(w, .cmp, width, acc, mem);
            try advance(w, "edi", try step(w, width));
        },
        .cmps => {
            // The source element minus the destination element (`cmp [esi], [edi]`).
            const src = try loadMem(w, width, try guestPtr(w, try loadReg(w, "esi")));
            const dst = try loadMem(w, width, try guestPtr(w, try loadReg(w, "edi")));
            _ = try alu.lower(w, .cmp, width, src, dst);
            const d = try step(w, width);
            try advance(w, "esi", d);
            try advance(w, "edi", d);
        },
    }
}

/// Lower one string instruction at `va`. Without a prefix it is one element. With rep, repe or
/// repne it is a loop in three blocks: the top tests the count (zero leaves every register and
/// flag as they were), the body runs one element and drops the count by one, and the done block
/// continues the function. movs, stos and lods repeat while the count is nonzero (F2 and F3 both).
/// scas and cmps also stop when ZF says so: repe (F3) continues while ZF is set, repne (F2) while it
/// is clear. Block labels carry the instruction's VA, so two string instructions never collide.
pub fn lower(w: *ir.Writer, va: u32, form: Form, insn: *const decode.Insn) !void {
    const has_rep = decode.hasAttr(insn, decode.attr_has_rep) or decode.hasAttr(insn, decode.attr_has_repe);
    const has_repne = decode.hasAttr(insn, decode.attr_has_repne);
    if (!has_rep and !has_repne) return element(w, form);

    const compares = form.kind == .scas or form.kind == .cmps;
    var buf: [8]u8 = undefined;
    const v = ir.va8(&buf, va);
    try w.line("  br label %srep_top_{s}", .{v});
    try w.line("srep_top_{s}:", .{v});
    const count = try loadReg(w, "ecx");
    const zero = w.tmp();
    try w.line("  %t{d} = icmp eq i32 {f}, 0", .{ zero, count });
    try w.line("  br i1 %t{d}, label %srep_done_{s}, label %srep_body_{s}", .{ zero, v, v });

    try w.line("srep_body_{s}:", .{v});
    try element(w, form);
    const cur = try loadReg(w, "ecx");
    const dec = try alu.binop(w, "sub", 32, cur, .{ .konst = 1 });
    try storeReg(w, "ecx", dec);
    if (compares) {
        // ZF is the flag of this element's compare. repe stops when it is clear; repne when it is set.
        const zf = try flags.load(w, .zf);
        if (has_repne) {
            try w.line("  br i1 {f}, label %srep_done_{s}, label %srep_top_{s}", .{ zf, v, v });
        } else {
            try w.line("  br i1 {f}, label %srep_top_{s}, label %srep_done_{s}", .{ zf, v, v });
        }
    } else {
        try w.line("  br label %srep_top_{s}", .{v});
    }
    try w.line("srep_done_{s}:", .{v});
}

test "formOf reads the element width from the last letter" {
    try testing.expectEqual(@as(?Form, .{ .kind = .movs, .width = 8 }), formOf("movsb"));
    try testing.expectEqual(@as(?Form, .{ .kind = .movs, .width = 16 }), formOf("movsw"));
    try testing.expectEqual(@as(?Form, .{ .kind = .cmps, .width = 32 }), formOf("cmpsd"));
    try testing.expectEqual(@as(?Form, .{ .kind = .scas, .width = 8 }), formOf("scasb"));
    // Not string forms: the ALU compare, the sign extensions and the x87 and SSE mnemonics.
    try testing.expectEqual(@as(?Form, null), formOf("cmp"));
    try testing.expectEqual(@as(?Form, null), formOf("movsx"));
    try testing.expectEqual(@as(?Form, null), formOf("movzx"));
    try testing.expectEqual(@as(?Form, null), formOf("movsq"));
}

test "a rep movs lowers to a loop with a zero-count test, the element and a DF step" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    const insn = decode.decodeOne(&.{ 0xF3, 0xA5 }, 0x00401005).insn;
    try lower(&w, 0x00401005, .{ .kind = .movs, .width = 32 }, &insn);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "srep_top_00401005:\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "icmp eq i32") != null);
    try testing.expect(std.mem.indexOf(u8, t, "select i1") != null);
    try testing.expect(std.mem.indexOf(u8, t, "srep_done_00401005:\n") != null);
    // Element by element: no bulk copy and no poison keyword.
    try testing.expect(std.mem.indexOf(u8, t, "memcpy") == null);
    try testing.expect(std.mem.indexOf(u8, t, "memmove") == null);
    try testing.expect(std.mem.indexOf(u8, t, "nsw") == null);
}

test "a repne scasb exits on ZF set, and a repe cmpsb exits on ZF clear" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    const ne = decode.decodeOne(&.{ 0xF2, 0xAE }, 0x00401005).insn;
    try lower(&w, 0x00401005, .{ .kind = .scas, .width = 8 }, &ne);
    try testing.expect(std.mem.indexOf(u8, w.text(), ", label %srep_done_00401005, label %srep_top_00401005") != null);

    var w2 = ir.Writer.init(testing.allocator);
    defer w2.deinit();
    const e = decode.decodeOne(&.{ 0xF3, 0xA6 }, 0x00401005).insn;
    try lower(&w2, 0x00401005, .{ .kind = .cmps, .width = 8 }, &e);
    try testing.expect(std.mem.indexOf(u8, w2.text(), ", label %srep_top_00401005, label %srep_done_00401005") != null);
}
