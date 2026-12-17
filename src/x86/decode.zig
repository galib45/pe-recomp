const std = @import("std");
const testing = std.testing;

/// Maximum operands per instruction (ZYDIS_MAX_OPERAND_COUNT, checked in zydis_shim.c).
pub const max_operands = 10;

/// Mirror of the C pe_operand struct (72 bytes). Scalars only.
pub const PeOperand = extern struct {
    type: u32,
    reg: u32,
    mem_base: u32,
    mem_index: u32,
    mem_scale: u32,
    mem_disp: i64,
    mem_has_disp: u32,
    imm: u64,
    imm_is_relative: u32,
    size_bits: u32,
    actions: u32,
    gpr_index: u32,
    mem_segment: u32,
};

/// Mirror of the C pe_insn struct (968 bytes). The fields after `ops` are the attributes, the
/// widths and the Zydis accessed-flag masks (plan 04-07 task 1).
pub const Insn = extern struct {
    status: u32,
    length: u32,
    operand_count_visible: u32,
    mnemonic: [32]u8,
    isa_name: [24]u8,
    category_name: [32]u8,
    text: [96]u8,
    operand_count: u32,
    has_branch_target: u32,
    branch_target: u32,
    ops: [max_operands]PeOperand,
    attributes: u64,
    operand_width: u32,
    address_width: u32,
    cpu_tested: u32,
    cpu_modified: u32,
    cpu_set0: u32,
    cpu_set1: u32,
    cpu_undefined: u32,
};

test "@sizeOf(Insn) == 968" {
    // Verify the struct size matches the C side (static_assert in zydis_shim.c).
    try testing.expectEqual(@as(usize, 968), @sizeOf(Insn));
}

test "@sizeOf(PeOperand) == 72" {
    try testing.expectEqual(@as(usize, 72), @sizeOf(PeOperand));
}

/// Zydis attribute bits (ZYDIS_ATTRIB_HAS_*, SharedTypes.h lines 626 to 711). Set on the decoded
/// instruction when the matching prefix is present; the lifter reads them, never the mnemonic text.
pub const attr_has_lock: u64 = 1 << 27;
pub const attr_has_rep: u64 = 1 << 28;
pub const attr_has_repe: u64 = 1 << 29;
pub const attr_has_repne: u64 = 1 << 30;
pub const attr_has_segment_cs: u64 = 1 << 37;
pub const attr_has_segment_ss: u64 = 1 << 38;
pub const attr_has_segment_ds: u64 = 1 << 39;
pub const attr_has_segment_es: u64 = 1 << 40;
pub const attr_has_segment_fs: u64 = 1 << 41;
pub const attr_has_segment_gs: u64 = 1 << 42;
pub const attr_has_operandsize: u64 = 1 << 43;
pub const attr_has_addresssize: u64 = 1 << 44;

/// True when the instruction carries the attribute bit `bit`.
pub fn hasAttr(insn: *const Insn, bit: u64) bool {
    return insn.attributes & bit != 0;
}

/// EFLAGS bit positions of the status flags (ZYDIS_CPUFLAG_*, DecoderTypes.h lines 282 to 314).
/// Zydis uses the same bit positions in its accessed-flag masks as the EFLAGS word does.
pub const cpu_cf: u32 = 1 << 0;
pub const cpu_pf: u32 = 1 << 2;
pub const cpu_af: u32 = 1 << 4;
pub const cpu_zf: u32 = 1 << 6;
pub const cpu_sf: u32 = 1 << 7;
pub const cpu_df: u32 = 1 << 10;
pub const cpu_of: u32 = 1 << 11;
/// The six status flags the lifter models (CF PF AF ZF SF OF).
pub const cpu_status: u32 = cpu_cf | cpu_pf | cpu_af | cpu_zf | cpu_sf | cpu_of;

/// Zydis accessed-flag masks of one instruction (ZydisAccessedFlags, DecoderTypes.h line 385).
pub const CpuFlagMasks = struct {
    tested: u32,
    modified: u32,
    set0: u32,
    set1: u32,
    undefined: u32,
};

/// The accessed-flag masks the decoder exported. All zero for an instruction with no flag effect.
pub fn cpuFlagMasks(insn: *const Insn) CpuFlagMasks {
    return .{
        .tested = insn.cpu_tested,
        .modified = insn.cpu_modified,
        .set0 = insn.cpu_set0,
        .set1 = insn.cpu_set1,
        .undefined = insn.cpu_undefined,
    };
}

/// Zydis segment register values (EnumRegister.h: ES=198, CS=199, SS=200, DS=201, FS=202, GS=203).
pub const register_cs: u32 = 199;
pub const register_ss: u32 = 200;
pub const register_ds: u32 = 201;
pub const register_es: u32 = 198;
pub const register_fs: u32 = 202;
pub const register_gs: u32 = 203;

/// True for a Zydis segment register value (ES through GS).
pub fn isSegmentRegister(reg: u32) bool {
    return reg >= register_es and reg <= register_gs;
}

/// Zydis operand type of a far pointer (ptr16:32), `call far` and `jmp far` (SharedTypes.h).
pub const operand_pointer: u32 = 3;

/// Zydis register value for "no register" (ZYDIS_REGISTER_NONE, EnumRegister.h).
pub const register_none: u32 = 0;
/// Zydis register value for EAX (ZYDIS_REGISTER_EAX, EnumRegister.h). Used by tests.
pub const register_eax: u32 = 37;

/// Zydis operand type values (ZYDIS_OPERAND_TYPE_*, SharedTypes.h).
pub const operand_register: u32 = 1;
pub const operand_memory: u32 = 2;
pub const operand_immediate: u32 = 4;

/// Zydis operand action masks (ZYDIS_OPERAND_ACTION_MASK_*, SharedTypes.h).
pub const operand_action_read: u32 = 1;
pub const operand_action_write: u32 = 2;

/// Number of operands Zydis reported (hidden operands included).
pub fn operandCount(insn: *const Insn) u32 {
    return insn.operand_count;
}

/// Operand `i`, or null when `i` is at or beyond the operand count.
pub fn operand(insn: *const Insn, i: usize) ?PeOperand {
    if (i >= insn.operand_count or i >= max_operands) return null;
    return insn.ops[i];
}

/// Absolute target VA of a relative branch (jmp, jcc, call rel32), or null.
pub fn branchTarget(insn: *const Insn) ?u32 {
    return if (insn.has_branch_target != 0) insn.branch_target else null;
}

/// C function declaration.
pub extern fn pe_decode_one(buf: [*c]const u8, len: usize, va: u32, out: *Insn) c_int;

/// Decode one instruction from bytes at the given VA.
/// Returns a struct with ok (true on ZYAN_SUCCESS) and the Insn.
pub fn decodeOne(bytes: []const u8, va: u32) struct { ok: bool, insn: Insn } {
    var insn: Insn = undefined;
    const result = pe_decode_one(bytes.ptr, bytes.len, va, &insn);
    return .{ .ok = result == 1, .insn = insn };
}

/// Convert the mnemonic buffer to a trimmed slice.
pub fn mnemonic(insn: *const Insn) []const u8 {
    return std.mem.trim(u8, &insn.mnemonic, &[_]u8{0});
}

/// Convert the ISA name buffer to a trimmed slice.
pub fn isaName(insn: *const Insn) []const u8 {
    return std.mem.trim(u8, &insn.isa_name, &[_]u8{0});
}

/// Convert the category name buffer to a trimmed slice.
pub fn categoryName(insn: *const Insn) []const u8 {
    return std.mem.trim(u8, &insn.category_name, &[_]u8{0});
}

/// Convert the text buffer to a trimmed slice.
pub fn text(insn: *const Insn) []const u8 {
    return std.mem.trim(u8, &insn.text, &[_]u8{0});
}

/// Status constants (from Zydis).
pub const ZYAN_SUCCESS: u32 = 0;
pub const ZYDIS_STATUS_NO_MORE_DATA: u32 = 0x80200000;
pub const ZYDIS_STATUS_DECODING_ERROR: u32 = 0x80200001;

test "decode table DT-01: fld st0 (x87)" {
    const bytes = &[_]u8{ 0xd9, 0xc0 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 2), result.insn.length);
    try testing.expectEqualStrings("fld", mnemonic(&result.insn));
    try testing.expectEqualStrings("X87", isaName(&result.insn));
    try testing.expectEqualStrings("X87_ALU", categoryName(&result.insn));
}

test "decode table DT-02: fldcw [mem] (x87)" {
    const bytes = &[_]u8{ 0xd9, 0x2d, 0x00, 0x10, 0x40, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 6), result.insn.length);
    try testing.expectEqualStrings("fldcw", mnemonic(&result.insn));
    try testing.expectEqualStrings("X87", isaName(&result.insn));
}

test "decode table DT-03: addps xmm0, xmm1 (SSE)" {
    const bytes = &[_]u8{ 0x0f, 0x58, 0xc1 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 3), result.insn.length);
    try testing.expectEqualStrings("addps", mnemonic(&result.insn));
    try testing.expectEqualStrings("SSE", isaName(&result.insn));
    try testing.expectEqualStrings("SSE", categoryName(&result.insn));
}

test "decode table DT-04: pxor xmm0, xmm0 (SSE2)" {
    const bytes = &[_]u8{ 0x66, 0x0f, 0xef, 0xc0 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 4), result.insn.length);
    try testing.expectEqualStrings("pxor", mnemonic(&result.insn));
    try testing.expectEqualStrings("SSE2", isaName(&result.insn));
    try testing.expectEqualStrings("LOGICAL", categoryName(&result.insn));
}

test "decode table DT-05: call rel32 (CALL)" {
    const bytes = &[_]u8{ 0xe8, 0x10, 0x00, 0x00, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 5), result.insn.length);
    try testing.expectEqualStrings("CALL", categoryName(&result.insn));
    try testing.expect(std.mem.indexOf(u8, text(&result.insn), "0x00401015") != null);
}

test "decode table DT-06: jz rel8 (COND_BR)" {
    const bytes = &[_]u8{ 0x74, 0x05 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 2), result.insn.length);
    try testing.expectEqualStrings("COND_BR", categoryName(&result.insn));
    try testing.expect(std.mem.indexOf(u8, text(&result.insn), "0x00401007") != null);
}

test "decode table DT-07: push r32 (operand_count_visible=1)" {
    const bytes = &[_]u8{ 0x55 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqualStrings("push", mnemonic(&result.insn));
    try testing.expectEqual(@as(u32, 1), result.insn.operand_count_visible);
}

test "decode table DT-08: ret (operand_count_visible=0)" {
    const bytes = &[_]u8{ 0xc3 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqualStrings("ret", mnemonic(&result.insn));
    try testing.expectEqual(@as(u32, 0), result.insn.operand_count_visible);
}

test "decode table DT-09: ud2" {
    const bytes = &[_]u8{ 0x0f, 0x0b };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(u32, 2), result.insn.length);
    try testing.expectEqualStrings("ud2", mnemonic(&result.insn));
}

test "decode table DT-10: undecodable (0f 04)" {
    const bytes = &[_]u8{ 0x0f, 0x04 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(!result.ok);
    try testing.expectEqual(@as(u32, 0x80200001), result.insn.status);
}

test "decode table DT-11: truncated fldcw (NO_MORE_DATA)" {
    const bytes = &[_]u8{ 0xd9, 0x2d, 0x00, 0x10 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(!result.ok);
    try testing.expectEqual(@as(u32, 0x80200000), result.insn.status);
}

test "decode table DT-12: empty slice (NO_MORE_DATA)" {
    const bytes: []const u8 = &[_]u8{};
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(!result.ok);
    try testing.expectEqual(@as(u32, 0x80200000), result.insn.status);
}

test "decode table DT-13: fstp st0 (X87)" {
    const bytes = &[_]u8{ 0xdd, 0xd8 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqualStrings("X87", isaName(&result.insn));
}

test "decode table DT-14: jmp [0x00401000 + eax*4] (indirect table form)" {
    const bytes = &[_]u8{ 0xff, 0x24, 0x85, 0x00, 0x10, 0x40, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqualStrings("jmp", mnemonic(&result.insn));
    try testing.expect(operandCount(&result.insn) >= 1);
    const op = operand(&result.insn, 0).?;
    try testing.expectEqual(operand_memory, op.type);
    try testing.expectEqual(register_none, op.mem_base);
    try testing.expectEqual(register_eax, op.mem_index);
    try testing.expectEqual(@as(u32, 4), op.mem_scale);
    try testing.expectEqual(@as(u32, 1), op.mem_has_disp);
    try testing.expectEqual(@as(i64, 0x00401000), op.mem_disp);
    try testing.expectEqual(@as(?u32, null), branchTarget(&result.insn));
}

test "decode table DT-15: call eax (register indirect)" {
    const bytes = &[_]u8{ 0xff, 0xd0 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqualStrings("call", mnemonic(&result.insn));
    try testing.expect(operandCount(&result.insn) >= 1);
    const op = operand(&result.insn, 0).?;
    try testing.expectEqual(operand_register, op.type);
    try testing.expectEqual(@as(u32, 0), op.gpr_index);
    try testing.expectEqual(@as(?u32, null), branchTarget(&result.insn));
}

test "decode table DT-16: call [0x00401000] (memory indirect)" {
    const bytes = &[_]u8{ 0xff, 0x15, 0x00, 0x10, 0x40, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expect(operandCount(&result.insn) >= 1);
    const op = operand(&result.insn, 0).?;
    try testing.expectEqual(operand_memory, op.type);
    try testing.expectEqual(register_none, op.mem_base);
    try testing.expectEqual(register_none, op.mem_index);
    try testing.expectEqual(@as(i64, 0x00401000), op.mem_disp);
    try testing.expectEqual(@as(?u32, null), branchTarget(&result.insn));
}

test "decode table DT-17: jmp eax (register indirect jump)" {
    const bytes = &[_]u8{ 0xff, 0xe0 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqualStrings("jmp", mnemonic(&result.insn));
    const op = operand(&result.insn, 0).?;
    try testing.expectEqual(operand_register, op.type);
    try testing.expectEqual(@as(u32, 0), op.gpr_index);
}

test "decode table DT-18: jmp rel32 to 0x00401015 (relative branch)" {
    const bytes = &[_]u8{ 0xe9, 0x10, 0x00, 0x00, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(?u32, 0x00401015), branchTarget(&result.insn));
    const op = operand(&result.insn, 0).?;
    try testing.expectEqual(@as(u32, 1), op.imm_is_relative);
}

test "decode table DT-19: call rel32 to 0x00401015 (relative branch)" {
    const bytes = &[_]u8{ 0xe8, 0x10, 0x00, 0x00, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    try testing.expectEqual(@as(?u32, 0x00401015), branchTarget(&result.insn));
    const op = operand(&result.insn, 0).?;
    try testing.expectEqual(operand_immediate, op.type);
    try testing.expectEqual(@as(u32, 1), op.imm_is_relative);
}

test "decode exports attributes, widths, segment and flag masks (plan 04-07 task 1)" {
    // add eax, ecx writes all six status flags and defines them.
    const add = decodeOne(&.{ 0x01, 0xC8 }, 0x00401000);
    try testing.expect(add.ok);
    const m = cpuFlagMasks(&add.insn);
    try testing.expectEqual(cpu_status, m.modified & cpu_status);
    try testing.expectEqual(@as(u32, 0), m.undefined);
    try testing.expectEqual(@as(u32, 32), add.insn.operand_width);
    try testing.expectEqual(@as(u32, 32), add.insn.address_width);

    // rep movsd (F3 A5): the REP attribute, not the mnemonic text, marks the prefix.
    const rep = decodeOne(&.{ 0xF3, 0xA5 }, 0x00401000);
    try testing.expect(rep.ok);
    try testing.expect(hasAttr(&rep.insn, attr_has_rep));
    try testing.expect(!hasAttr(&rep.insn, attr_has_repne));
    try testing.expect(!hasAttr(&rep.insn, attr_has_segment_fs));

    // mov eax, fs:[0] (64 A1 00 00 00 00): the FS attribute and the memory operand's segment.
    const fs = decodeOne(&.{ 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00 }, 0x00401000);
    try testing.expect(fs.ok);
    try testing.expect(hasAttr(&fs.insn, attr_has_segment_fs));
    const mem = operand(&fs.insn, 1).?;
    try testing.expectEqual(operand_memory, mem.type);
    try testing.expectEqual(register_fs, mem.mem_segment);
    // A plain memory operand (no prefix) reports no segment attribute.
    const plain = decodeOne(&.{ 0x8B, 0x00 }, 0x00401000);
    try testing.expect(plain.ok);
    try testing.expect(!hasAttr(&plain.insn, attr_has_segment_fs));
}
