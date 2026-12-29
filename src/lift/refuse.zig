const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");
const strings = @import("strings.zig");
const x87 = @import("x87.zig");

/// One refused class of mnemonics: the exact Zydis spellings and the ISA-set prefixes it covers, and
/// the fixed reason printed after `unsupported <mnemonic>: `. A class names the phase that owns the
/// form, or the fact that puts it out of the set (LIFT-01, plan 04-07 task 3).
pub const Class = struct {
    mnemonics: []const []const u8 = &.{},
    isa_prefixes: []const []const u8 = &.{},
    reason: []const u8,
};

/// The refusal table. Entries here are checked before any handler (x86.zig `lowerInsn`), so a refused
/// form never reaches lowering. A mnemonic not in the table and not lowered is refused by the
/// dispatcher with the reason in `not_in_set`.
pub const classes = [_]Class{
    .{ .isa_prefixes = &.{"X87"}, .mnemonics = &.{"fwait"}, .reason = "x87 (Phase 5)" },
    .{ .isa_prefixes = &.{ "SSE", "SSSE", "MMX", "AVX", "3DNOW" }, .reason = "SSE or MMX (later phase)" },
    .{ .mnemonics = &.{ "int", "int3" }, .reason = reason_int },
    .{ .mnemonics = &.{ "into", "hlt", "ud2" }, .reason = "trap instruction (Phase 6)" },
    .{ .mnemonics = &.{ "in", "out", "insb", "insw", "insd", "outsb", "outsw", "outsd" }, .reason = "port I/O" },
    .{ .mnemonics = &.{ "cli", "sti" }, .reason = "interrupt flag" },
    .{ .mnemonics = &.{ "aaa", "aas", "daa", "das", "aam", "aad" }, .reason = "BCD (not in Phase 4 set)" },
    .{ .mnemonics = &.{ "bound", "arpl", "verr", "verw", "sldt", "lldt", "lss", "lfs", "lgs" }, .reason = "system or segment instruction" },
    .{ .mnemonics = &.{ "retf", "iretd" }, .reason = "far control transfer" },
    .{ .mnemonics = &.{ "cpuid", "rdtsc" }, .reason = "CPU identification or timing" },
};

/// The reason for a mnemonic that no lowering covers.
pub const not_in_set = "not in the Phase 4 instruction set";

/// Where a refusal was raised: the instruction's VA and its fixed reason. The lowering fills it at
/// the refusal. Function mode prints the refusal and stops; whole mode turns it into a trap at `va`
/// (plan 06-03).
pub const Diag = struct {
    va: u32 = 0,
    reason: []const u8 = "",
};

/// `int n` and `int3`. Whole mode keeps the function and traps at the instruction; every other refusal
/// makes the function a fallback. Function mode refuses it like the rest.
pub const reason_int = "software interrupt";

/// Reasons for the prefix and operand classes that the table above does not name.
pub const reason_lock = "lock prefix";
pub const reason_addr16 = "16-bit address size";
pub const reason_gs = "gs segment is not supported yet";
pub const reason_fs_string = "fs segment on a string instruction";
pub const reason_ss = "segment override ss is not supported yet";
pub const reason_rep_non_string = "rep prefix on a non-string instruction";
pub const reason_rep_both = "rep and repne prefixes together";
pub const reason_segment_move = "segment register move";
/// A compare in another function set the bits this one reads (P5-06).
pub const reason_x87_status = "x87 status read without a compare in the function (Phase 5)";
pub const reason_far = "far control transfer";
/// `enter imm16, level` with a nonzero nesting level (plan 06-08b, D-19). Level 0 is lifted.
pub const reason_enter_nesting = "enter with nesting level above 0 (not lifted)";

/// The nesting level of an `enter` (its second immediate operand, Zydis operand order). Null when
/// the form has no second immediate, so the caller can refuse it.
pub fn enterNesting(insn: *const decode.Insn) ?u64 {
    var i: usize = 0;
    var seen: usize = 0;
    while (decode.operand(insn, i)) |op| : (i += 1) {
        if (op.type != decode.operand_immediate) continue;
        if (seen == 1) return op.imm & 0xFF;
        seen += 1;
    }
    return null;
}

/// The legacy prefixes in front of the opcode, read from the instruction bytes, and the opcode byte.
/// Zydis does not set a rep attribute on every prefixed form (`F3 C3` carries none), so the rep and
/// far checks read the bytes too.
const Scan = struct { f2: bool = false, f3: bool = false, opcode: u8 = 0 };

fn scanPrefixes(bytes: []const u8) Scan {
    var out: Scan = .{};
    for (bytes) |b| switch (b) {
        0xF2 => out.f2 = true,
        0xF3 => out.f3 = true,
        0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0 => {},
        else => {
            out.opcode = b;
            return out;
        },
    };
    return out;
}

/// The reason a decoded instruction is refused, or null when lowering may handle it. `bytes` are the
/// instruction's own bytes. Segment, lock and address-size prefixes come from the decoder attributes;
/// the rep prefixes and the far return opcodes come from the bytes. es and cs are not refused: they
/// are flat memory: es and ds always hold the flat selector (`selectorOf`), and the
/// Linux host defines no CS base (plan 06-07 Task 1). ss stays refused: no check was run for it.
pub fn check(insn: *const decode.Insn, bytes: []const u8) ?[]const u8 {
    if (decode.hasAttr(insn, decode.attr_has_lock)) return reason_lock;
    if (insn.address_width == 16) return reason_addr16;
    if (decode.hasAttr(insn, decode.attr_has_segment_gs)) return reason_gs;
    if (decode.hasAttr(insn, decode.attr_has_segment_ss)) return reason_ss;

    // The class table comes before the prefix and operand checks, so a mandatory SSE prefix (F3 0F 10)
    // gives the SSE reason, and lss, lfs and lgs (which name a segment operand) give the class reason.
    const mnem = decode.mnemonic(insn);
    // enter is lifted only for nesting level 0 (D-19). A missing level fails closed.
    if (std.mem.eql(u8, mnem, "enter")) {
        const level = enterNesting(insn) orelse return reason_enter_nesting;
        if (level != 0) return reason_enter_nesting;
    }
    const isa = decode.isaName(insn);
    // The x87 forms that x87.zig lowers pass the class table by encoding; the rest of X87 stays refused.
    const lowered_x87 = x87.formOf(bytes) != null;
    for (classes) |cls| {
        if (lowered_x87) break;
        for (cls.mnemonics) |m| {
            if (std.mem.eql(u8, m, mnem)) return cls.reason;
        }
        for (cls.isa_prefixes) |p| {
            if (std.mem.startsWith(u8, isa, p)) return cls.reason;
        }
    }

    // The string lowering computes its own addresses, with no segment base.
    if (decode.hasAttr(insn, decode.attr_has_segment_fs) and strings.formOf(mnem) != null) return reason_fs_string;

    const scan = scanPrefixes(bytes);
    const has_rep_attr = decode.hasAttr(insn, decode.attr_has_rep) or decode.hasAttr(insn, decode.attr_has_repe) or
        decode.hasAttr(insn, decode.attr_has_repne);
    if (has_rep_attr or scan.f2 or scan.f3) {
        if (scan.f2 and scan.f3) return reason_rep_both;
        if (strings.formOf(mnem) == null or !strings.hasIntegerIsa(insn)) return reason_rep_non_string;
    }
    if (scan.opcode == 0xCA or scan.opcode == 0xCB) return reason_far; // retf: Zydis reports it as ret
    if (refusedSegmentOperand(insn, mnem)) return reason_segment_move;
    if (hasPointerOperand(insn)) return reason_far;
    return null;
}

/// The fixed selector of a segment register, or null for any other register. The values are the ones a
/// 32-bit process sees on 64-bit Windows; the flat ones are the same on 64-bit Linux.
pub fn selectorOf(reg: u32) ?u16 {
    return switch (reg) {
        decode.register_es, decode.register_es + 2, decode.register_es + 3 => 0x2B, // es, ss, ds
        decode.register_es + 1 => 0x23, // cs
        decode.register_fs => 0x53,
        decode.register_fs + 1 => 0x2B, // gs
        else => null,
    };
}

/// True when a segment register operand has no lowering. mov and push read all six. mov, les and lds
/// write es and ds. pop also writes fs and gs, because it ends a push/pop save and the value is dropped;
/// a mov to fs or gs may set another base, so it stays refused.
fn refusedSegmentOperand(insn: *const decode.Insn, mnem: []const u8) bool {
    var i: usize = 0;
    while (decode.operand(insn, i)) |op| : (i += 1) {
        if (op.type != decode.operand_register or !decode.isSegmentRegister(op.reg)) continue;
        if (std.mem.eql(u8, mnem, "push")) continue;
        const is_mov = std.mem.eql(u8, mnem, "mov");
        if (is_mov and i == 1) continue;
        const is_pop = std.mem.eql(u8, mnem, "pop");
        const is_far = std.mem.eql(u8, mnem, "les") or std.mem.eql(u8, mnem, "lds");
        if (!is_mov and !is_pop and !is_far) return true;
        if (op.reg == decode.register_es or op.reg == decode.register_es + 3) continue;
        if (!is_pop or op.reg < decode.register_fs) return true;
    }
    return false;
}

/// True when an operand is a far pointer (`call far` and `jmp far` name one).
fn hasPointerOperand(insn: *const decode.Insn) bool {
    var i: usize = 0;
    while (decode.operand(insn, i)) |op| : (i += 1) {
        if (op.type == decode.operand_pointer) return true;
    }
    return false;
}

/// Decode a byte sequence at 0x00401005 (the VA the lift tests refuse at) and return the reason.
fn reasonOf(bytes: []const u8) ?[]const u8 {
    const r = decode.decodeOne(bytes, 0x00401005);
    if (!r.ok) return null;
    return check(&r.insn, bytes);
}

test "refuse: every class in the table refuses its form with its reason" {
    // One row per refused form. A row whose reason is null means the form is not refused.
    const rows = [_]struct { bytes: []const u8, reason: []const u8 }{
        .{ .bytes = &.{0xCC}, .reason = reason_int }, // int3
        .{ .bytes = &.{ 0xCD, 0x80 }, .reason = reason_int }, // int 0x80
        .{ .bytes = &.{0xCE}, .reason = "trap instruction (Phase 6)" }, // into
        .{ .bytes = &.{0xF4}, .reason = "trap instruction (Phase 6)" }, // hlt
        .{ .bytes = &.{ 0x0F, 0x0B }, .reason = "trap instruction (Phase 6)" }, // ud2
        .{ .bytes = &.{0xEC}, .reason = "port I/O" }, // in al, dx
        .{ .bytes = &.{0xEE}, .reason = "port I/O" }, // out dx, al
        .{ .bytes = &.{0x6C}, .reason = "port I/O" }, // insb
        .{ .bytes = &.{0x6E}, .reason = "port I/O" }, // outsb
        .{ .bytes = &.{0xFA}, .reason = "interrupt flag" }, // cli
        .{ .bytes = &.{0xFB}, .reason = "interrupt flag" }, // sti
        .{ .bytes = &.{0x37}, .reason = "BCD (not in Phase 4 set)" }, // aaa
        .{ .bytes = &.{ 0xD4, 0x0A }, .reason = "BCD (not in Phase 4 set)" }, // aam
        .{ .bytes = &.{ 0x62, 0x00 }, .reason = "system or segment instruction" }, // bound eax, [eax]
        .{ .bytes = &.{ 0x63, 0xC8 }, .reason = "system or segment instruction" }, // arpl ax, cx
        .{ .bytes = &.{ 0x0F, 0x00, 0x20 }, .reason = "system or segment instruction" }, // verr [eax]
        .{ .bytes = &.{ 0x0F, 0x00, 0x00 }, .reason = "system or segment instruction" }, // sldt [eax]
        .{ .bytes = &.{ 0x0F, 0xB2, 0x00 }, .reason = "system or segment instruction" }, // lss eax, [eax]
        .{ .bytes = &.{ 0x0F, 0xB4, 0x00 }, .reason = "system or segment instruction" }, // lfs eax, [eax]
        .{ .bytes = &.{ 0x8E, 0xE0 }, .reason = "segment register move" }, // mov fs, eax
        .{ .bytes = &.{ 0x8E, 0xD0 }, .reason = "segment register move" }, // mov ss, eax
        .{ .bytes = &.{ 0x8E, 0xE8 }, .reason = "segment register move" }, // mov gs, eax
        .{ .bytes = &.{0x17}, .reason = "segment register move" }, // pop ss
        .{ .bytes = &.{ 0x9A, 0, 0, 0, 0, 0, 0 }, .reason = "far control transfer" }, // call far
        .{ .bytes = &.{ 0xEA, 0, 0, 0, 0, 0, 0 }, .reason = "far control transfer" }, // jmp far
        .{ .bytes = &.{0xCB}, .reason = "far control transfer" }, // retf
        .{ .bytes = &.{0xCF}, .reason = "far control transfer" }, // iretd
        .{ .bytes = &.{ 0x0F, 0xA2 }, .reason = "CPU identification or timing" }, // cpuid
        .{ .bytes = &.{ 0x0F, 0x31 }, .reason = "CPU identification or timing" }, // rdtsc
        .{ .bytes = &.{ 0xC8, 0x10, 0x00, 0x01 }, .reason = reason_enter_nesting }, // enter 0x10, 1
        .{ .bytes = &.{ 0xD9, 0xFA }, .reason = "x87 (Phase 5)" }, // fsqrt
        .{ .bytes = &.{ 0xD9, 0xF1 }, .reason = "x87 (Phase 5)" }, // fyl2x
        .{ .bytes = &.{ 0xD9, 0xF5 }, .reason = "x87 (Phase 5)" }, // fprem1
        .{ .bytes = &.{ 0xD9, 0xE5 }, .reason = "x87 (Phase 5)" }, // fxam
        .{ .bytes = &.{ 0xD9, 0x30 }, .reason = "x87 (Phase 5)" }, // fnstenv [eax]
        .{ .bytes = &.{ 0x0F, 0x58, 0xC1 }, .reason = "SSE or MMX (later phase)" }, // addps xmm0, xmm1
        .{ .bytes = &.{ 0xF0, 0x01, 0x08 }, .reason = "lock prefix" }, // lock add [eax], ecx
        .{ .bytes = &.{ 0x67, 0x8B, 0x00 }, .reason = "16-bit address size" }, // mov eax, [bx+si]
        .{ .bytes = &.{ 0x64, 0xA4 }, .reason = reason_fs_string }, // movsb es:[edi], fs:[esi]
        .{ .bytes = &.{ 0x65, 0xA1, 0, 0, 0, 0 }, .reason = reason_gs }, // mov eax, gs:[0]
        .{ .bytes = &.{ 0x36, 0x8B, 0x00 }, .reason = "segment override ss is not supported yet" }, // mov eax, ss:[eax]
        .{ .bytes = &.{ 0xF3, 0xC3 }, .reason = "rep prefix on a non-string instruction" }, // rep ret
        .{ .bytes = &.{ 0xF3, 0xF2, 0xA4 }, .reason = "rep and repne prefixes together" }, // rep and repne movsb
    };
    for (rows) |row| {
        const got = reasonOf(row.bytes) orelse {
            std.debug.print("refuse: no refusal for bytes {x}\n", .{row.bytes});
            return error.TestExpectedRefusal;
        };
        if (!std.mem.eql(u8, got, row.reason)) {
            std.debug.print("refuse: bytes {x}: got \"{s}\", want \"{s}\"\n", .{ row.bytes, got, row.reason });
            return error.TestUnexpectedResult;
        }
    }
    try testing.expect(rows.len >= 15);
}

test "refuse: the forms the lift covers are not refused" {
    // es and cs are flat memory, so they are not refused (plan 06-07: the Linux host's CS base is 0).
    // ds is the flat default. A stack-relative load has no segment attribute, because Zydis reports SS
    // only for an explicit prefix. Rep on a string and an integer add are lowered.
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x26, 0x8B, 0x00 })); // mov eax, es:[eax]
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x3E, 0x8B, 0x00 })); // mov eax, ds:[eax]
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x2E, 0x8B, 0x00 })); // mov eax, cs:[eax]
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x2E, 0x8B, 0x05, 0x10, 0x20, 0x40, 0x00 })); // mov eax, cs:[0x00402010]
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x64, 0xA1, 0, 0, 0, 0 })); // mov eax, fs:[0]
    // ss stays refused: no check was run for it (plan 06-07, decision D-08).
    try testing.expectEqualStrings("segment override ss is not supported yet", reason_ss);
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0xC8, 0x38, 0x00, 0x00 })); // enter 0x38, 0 (D-19)
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x01, 0xC8 })); // add eax, ecx
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0xF3, 0xA5 })); // rep movsd
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0xF2, 0xAE })); // repne scasb
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x8B, 0x44, 0x24, 0x04 })); // mov eax, [esp+4]
    // bt is in no table: the table does not name it, so check returns null and the dispatcher refuses
    // it as not_in_set (the lift test table covers that line).
    try testing.expectEqual(@as(?[]const u8, null), reasonOf(&.{ 0x0F, 0xA3, 0xC8 }));
    try testing.expectEqualStrings("not in the Phase 4 instruction set", not_in_set);
}
