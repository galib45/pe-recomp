const std = @import("std");
const testing = std.testing;

/// Mirror of the C pe_insn struct (196 bytes).
pub const Insn = extern struct {
    status: u32,
    length: u32,
    operand_count_visible: u32,
    mnemonic: [32]u8,
    isa_name: [24]u8,
    category_name: [32]u8,
    text: [96]u8,
};

test "@sizeOf(Insn) == 196" {
    // Verify the struct size matches the C side.
    try testing.expectEqual(@sizeOf(Insn), 196);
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
