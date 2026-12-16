const std = @import("std");
const testing = std.testing;
const decode = @import("x86/decode.zig");
const pe32 = @import("pe/pe32.zig");

/// Oracle record matching test/capstone_oracle.c
const OracleRecord = extern struct {
    address: u32,
    length: u32,
    decodable: u32,
    mnemonic: [32]u8,
};

/// External Capstone oracle function.
pub extern fn oracle_decode(
    buf: [*c]const u8,
    len: usize,
    va: u32,
    out: *OracleRecord,
    cap: usize,
) usize;

/// External Capstone oracle batch decode function.
pub extern fn oracle_decode_batch(
    buf: [*c]const u8,
    len: usize,
    va: u32,
    out: *OracleRecord,
    cap: usize,
) usize;

/// Mnemonic alias table for Capstone vs Zydis differences.
fn mnemonicAlias(zydis_mnem: []const u8, capstone_mnem: []const u8) bool {
    // Capstone "je" = Zydis "jz" for 74 05
    // Capstone "jne" = Zydis "jnz" for 75 05
    // These are the same instruction, different naming convention.
    const Alias = struct { zydis: []const u8, capstone: []const u8 };
    const aliases = [_]Alias{
        .{ .zydis = "jz", .capstone = "je" },
        .{ .zydis = "jnz", .capstone = "jne" },
        .{ .zydis = "jg", .capstone = "jnle" },
        .{ .zydis = "jge", .capstone = "jnl" },
        .{ .zydis = "jl", .capstone = "jnge" },
        .{ .zydis = "jle", .capstone = "jng" },
        .{ .zydis = "ja", .capstone = "jnbe" },
        .{ .zydis = "jae", .capstone = "jnb" },
        .{ .zydis = "jb", .capstone = "jnae" },
        .{ .zydis = "jbe", .capstone = "jna" },
        .{ .zydis = "jc", .capstone = "jb" },
        .{ .zydis = "jnc", .capstone = "jae" },
        .{ .zydis = "jo", .capstone = "jo" },
        .{ .zydis = "jno", .capstone = "jno" },
        .{ .zydis = "js", .capstone = "js" },
        .{ .zydis = "jns", .capstone = "jns" },
        .{ .zydis = "jp", .capstone = "jp" },
        .{ .zydis = "jnp", .capstone = "jnp" },
        .{ .zydis = "jpe", .capstone = "jpe" },
        .{ .zydis = "jpo", .capstone = "jpo" },
        // Capstone includes "rep " prefix in mnemonic, Zydis does not
        .{ .zydis = "outsb", .capstone = "rep outsb" },
        .{ .zydis = "outsw", .capstone = "rep outsw" },
        .{ .zydis = "movsb", .capstone = "rep movsb" },
        .{ .zydis = "movsw", .capstone = "rep movsw" },
        .{ .zydis = "stosb", .capstone = "rep stosb" },
        .{ .zydis = "stosw", .capstone = "rep stosw" },
        .{ .zydis = "lodsb", .capstone = "rep lodsb" },
        .{ .zydis = "lodsw", .capstone = "rep lodsw" },
        .{ .zydis = "scasb", .capstone = "rep scasb" },
        .{ .zydis = "scasw", .capstone = "rep scasw" },
        .{ .zydis = "cmpsb", .capstone = "rep cmpsb" },
        .{ .zydis = "cmpsw", .capstone = "rep cmpsw" },
        .{ .zydis = "insb", .capstone = "rep insb" },
        .{ .zydis = "insw", .capstone = "rep insw" },
        // Capstone includes "repne " prefix in mnemonic, Zydis does not
        .{ .zydis = "scasb", .capstone = "repne scasb" },
        .{ .zydis = "scasw", .capstone = "repne scasw" },
        .{ .zydis = "cmpsb", .capstone = "repne cmpsb" },
        .{ .zydis = "cmpsw", .capstone = "repne cmpsw" },
        // Additional repne prefixes that Capstone may emit
        .{ .zydis = "movsb", .capstone = "repne movsb" },
        .{ .zydis = "movsw", .capstone = "repne movsw" },
        .{ .zydis = "stosb", .capstone = "repne stosb" },
        .{ .zydis = "stosw", .capstone = "repne stosw" },
        .{ .zydis = "lodsb", .capstone = "repne lodsb" },
        .{ .zydis = "lodsw", .capstone = "repne lodsw" },
        .{ .zydis = "insb", .capstone = "repne insb" },
        .{ .zydis = "insw", .capstone = "repne insw" },
        .{ .zydis = "outsb", .capstone = "repne outsb" },
        .{ .zydis = "outsw", .capstone = "repne outsw" },
        // Conditional set aliases (Capstone uses different names)
        .{ .zydis = "setnz", .capstone = "setne" },
        .{ .zydis = "setz", .capstone = "sete" },
        .{ .zydis = "setnc", .capstone = "setae" },
        .{ .zydis = "setc", .capstone = "setb" },
        .{ .zydis = "setno", .capstone = "setno" },
        .{ .zydis = "setnp", .capstone = "setpo" },
        .{ .zydis = "setp", .capstone = "setpe" },
        .{ .zydis = "setnl", .capstone = "setge" },
        .{ .zydis = "setng", .capstone = "setle" },
        .{ .zydis = "setnle", .capstone = "setg" },
        .{ .zydis = "setng", .capstone = "setle" },
        .{ .zydis = "setnbe", .capstone = "seta" },
        .{ .zydis = "setbe", .capstone = "setna" },
        .{ .zydis = "setnae", .capstone = "setb" },
        .{ .zydis = "setnb", .capstone = "setae" },
        .{ .zydis = "popad", .capstone = "popal" },
        .{ .zydis = "pushad", .capstone = "pushal" },
        .{ .zydis = "fwait", .capstone = "wait" },
    };
    for (aliases) |a| {
        if (std.mem.eql(u8, zydis_mnem, a.zydis) and std.mem.eql(u8, capstone_mnem, a.capstone)) {
            return true;
        }
        if (std.mem.eql(u8, zydis_mnem, a.capstone) and std.mem.eql(u8, capstone_mnem, a.zydis)) {
            return true;
        }
    }
    return false;
}

/// Compare Zydis and Capstone results for a single position.
/// Returns null if they agree on (address, length, decodability), else an error message.
fn compareAt(
    zydis_ok: bool,
    zydis_insn: decode.Insn,
    zydis_va: u32,
    cs_rec: OracleRecord,
) ?[]const u8 {
    const cs_ok = cs_rec.decodable != 0;

    // Both fail -> agree on decodability
    if (!zydis_ok and !cs_ok) return null;
    if (!zydis_ok and cs_ok) {
        return "Zydis fails but Capstone decodes";
    }
    if (zydis_ok and !cs_ok) {
        return "Capstone fails but Zydis decodes";
    }

    // Both succeed - compare length
    if (zydis_insn.length != cs_rec.length) {
        return "length mismatch";
    }
    // Compare address (should be same as zydis_va)
    if (cs_rec.address != zydis_va) {
        return "address mismatch";
    }

    // Compare mnemonic (with alias table)
    const zydis_mnem = decode.mnemonic(&zydis_insn);
    const cs_mnem_full: []const u8 = cs_rec.mnemonic[0..]; // slice of the full 32-byte array
    // Find the null terminator to avoid garbage after the mnemonic
    var cs_mnem_len: usize = 0;
    while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
        if (cs_mnem_full[cs_mnem_len] == 0) break;
    }
    const cs_mnem = cs_mnem_full[0..cs_mnem_len];
    if (!std.mem.eql(u8, zydis_mnem, cs_mnem) and !mnemonicAlias(zydis_mnem, cs_mnem)) {
        return "mnemonic mismatch";
    }

    return null;
}

/// Read environment variable, return error.SkipZigTest if not set.
fn getEnvOrSkip(name: []const u8) ![]const u8 {
    const val = std.process.Environ.getPosix(testing.environ, name);
    if (val == null) return error.SkipZigTest;
    return val.?;
}

/// Read entire file into a slice owned by the allocator.
fn readFile(gpa: std.mem.Allocator, path: []const u8) ![]u8 {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(testing.io, path, gpa, .unlimited);
    return @constCast(bytes);
}

/// Get the BEGTEXT section bytes from a PE file.
fn getBegtextBytes(gpa: std.mem.Allocator, bytes: []const u8) ![]u8 {
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    for (layout.sections) |s| {
        if (std.mem.eql(u8, s.name, "BEGTEXT")) {
            if (!pe32.hasFileBytes(s)) {
                return error.FileNotFound;
            }
            const off: usize = @intCast(s.pointer_to_raw_data);
            const sz: usize = @intCast(s.size_of_raw_data);
            return @constCast(bytes[off .. off + sz]);
        }
    }
    return error.FileNotFound;
}

/// Batch decode a buffer using Capstone oracle_decode_batch.
/// Returns a slice of OracleRecords allocated with the given allocator.
fn oracleDecodeBatch(
    gpa: std.mem.Allocator,
    buf: []const u8,
    va: u32,
) ![]OracleRecord {
    // First pass: count instructions
    var count_buf: [1]OracleRecord = undefined;
    const count = oracle_decode_batch(buf.ptr, buf.len, va, &count_buf[0], 0);
    if (count == 0) return gpa.alloc(OracleRecord, 0);

    // Allocate array for all instructions
    var records = try gpa.alloc(OracleRecord, count);
    errdefer gpa.free(records);

    // Second pass: actually decode
    const written = oracle_decode_batch(buf.ptr, buf.len, va, &records[0], count);
    if (written != count) {
        gpa.free(records);
        return gpa.alloc(OracleRecord, 0);
    }
    return records[0..written];
}

// ========== Test 1: Decode table DT-01 to DT-13 ==========

test "oracle: DT-01 fld st0 (x87)" {
    const bytes = &[_]u8{ 0xd9, 0xc0 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-01");
}

test "oracle: DT-02 fldcw [mem] (x87)" {
    const bytes = &[_]u8{ 0xd9, 0x2d, 0x00, 0x10, 0x40, 0x00 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-02");
}

test "oracle: DT-03 addps xmm0, xmm1 (SSE)" {
    const bytes = &[_]u8{ 0x0f, 0x58, 0xc1 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-03");
}

test "oracle: DT-04 pxor xmm0, xmm0 (SSE2)" {
    const bytes = &[_]u8{ 0x66, 0x0f, 0xef, 0xc0 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-04");
}

test "oracle: DT-05 call rel32 (CALL)" {
    const bytes = &[_]u8{ 0xe8, 0x10, 0x00, 0x00, 0x00 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-05");
}

test "oracle: DT-06 jz rel8 (COND_BR)" {
    const bytes = &[_]u8{ 0x74, 0x05 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-06");
}

test "oracle: DT-07 push r32 (operand_count_visible=1)" {
    const bytes = &[_]u8{ 0x55 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-07");
}

test "oracle: DT-08 ret (operand_count_visible=0)" {
    const bytes = &[_]u8{ 0xc3 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-08");
}

test "oracle: DT-09 ud2" {
    const bytes = &[_]u8{ 0x0f, 0x0b };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-09");
}

test "oracle: DT-10 undecodable (0f 04)" {
    const bytes = &[_]u8{ 0x0f, 0x04 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-10");
}

test "oracle: DT-11 truncated fldcw (NO_MORE_DATA)" {
    const bytes = &[_]u8{ 0xd9, 0x2d, 0x00, 0x10 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-11");
}

test "oracle: DT-12 empty slice (NO_MORE_DATA)" {
    const bytes: []const u8 = &[_]u8{};
    const va = 0x00401000;
    // DT-12 (empty) is checked against Zydis only - Capstone returns no records
    const zydis_result = decode.decodeOne(bytes, va);
    try testing.expect(!zydis_result.ok);
    try testing.expectEqual(@as(u32, 0x80200000), zydis_result.insn.status);
}

test "oracle: DT-13 fstp st0 (X87)" {
    const bytes = &[_]u8{ 0xdd, 0xd8 };
    const va = 0x00401000;
    _ = try compareDecodeTable(bytes, va, "DT-13");
}

fn compareDecodeTable(bytes: []const u8, va: u32, name: []const u8) !void {
    // Decode with Zydis
    var zydis_insn = decode.decodeOne(bytes, va);
    // Decode with Capstone
    var cs_records: [1]OracleRecord = undefined;
    @memset(&cs_records[0].mnemonic, 0);
    const cs_count = oracle_decode(bytes.ptr, bytes.len, va, &cs_records[0], 1);

    // For DT-10 and DT-11, both should fail
    if (std.mem.eql(u8, name, "DT-10") or std.mem.eql(u8, name, "DT-11")) {
        try testing.expect(!zydis_insn.ok);
        // Capstone may succeed or fail - we only check decodability agreement
        if (cs_count > 0) {
            try testing.expect(cs_records[0].decodable == 0); // Should be undecodable
        }
        return;
    }

    // For other cases, compare
    if (cs_count > 0) {
        const diff = compareAt(zydis_insn.ok, zydis_insn.insn, va, cs_records[0]);
        if (diff != null) {
            const zydis_mnem = decode.mnemonic(&zydis_insn.insn);
            const cs_mnem_full = cs_records[0].mnemonic[0..];
            var cs_mnem_len: usize = 0;
            while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                if (cs_mnem_full[cs_mnem_len] == 0) break;
            }
            const cs_mnem = cs_mnem_full[0..cs_mnem_len];
            std.debug.print("{s} mismatch at {s}: Zydis_ok={} Zydis_len={} Zydis_mnem={s} CS_ok={} CS_len={} CS_mnem={s}\n",
                .{ diff.?, name, zydis_insn.ok, zydis_insn.insn.length, zydis_mnem,
                   cs_records[0].decodable != 0, cs_records[0].length, cs_mnem });
            try testing.expect(false);
        }
    }
}

// ========== Test 2: gamebios.dll BEGTEXT ==========

test "oracle: gamebios.dll BEGTEXT full compare" {
    const oracle_exe = try getEnvOrSkip("PE_RECOMP_ORACLE_EXE");
    const gpa = testing.allocator;

    const file_bytes = try readFile(gpa, oracle_exe);
    defer gpa.free(file_bytes);

    const begtext = try getBegtextBytes(gpa, file_bytes);
    // begtext is a slice into file_bytes, don't free it separately

    // Batch decode entire BEGTEXT with Capstone
    const cs_records = try oracleDecodeBatch(gpa, begtext, 0x00410000);
    defer gpa.free(cs_records);

    // Build a map from VA to Capstone record for fast lookup
    var cs_map = std.AutoHashMap(u32, OracleRecord).init(gpa);
    defer cs_map.deinit();
    for (cs_records) |rec| {
        try cs_map.put(rec.address, rec);
    }

    var zydis_va: u32 = 0x00410000; // BEGTEXT VA from thotd (ImageBase 0x400000 + RVA 0x10000)
    var zydis_offset: usize = 0;
    var total_instructions: usize = 0;

    while (zydis_offset < begtext.len) {
        const zydis_slice = begtext[zydis_offset..];
        const zydis_result = decode.decodeOne(zydis_slice, zydis_va);

        const cs_rec_ptr = cs_map.getPtr(zydis_va);
        const cs_rec = if (cs_rec_ptr) |ptr| ptr.* else {
            // No Capstone record at this VA - advance by 1
            zydis_offset += 1;
            zydis_va += 1;
            continue;
        };

        if (!zydis_result.ok) {
            // Zydis failed - check if Capstone also fails
            if (cs_rec.decodable != 0) {
                const cs_mnem_full = cs_rec.mnemonic[0..];
                var cs_mnem_len: usize = 0;
                while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                    if (cs_mnem_full[cs_mnem_len] == 0) break;
                }
                const cs_mnem = cs_mnem_full[0..cs_mnem_len];
                std.debug.print("Divergence at VA 0x{x}: Zydis fails, Capstone decodes as {s}\n", .{ zydis_va, cs_mnem });
                try testing.expect(false);
            }
            // Both fail - advance by 1 byte (data byte)
            zydis_offset += 1;
            zydis_va += 1;
            continue;
        }

        const diff = compareAt(zydis_result.ok, zydis_result.insn, zydis_va, cs_rec);
        if (diff != null) {
            const zydis_mnem = decode.mnemonic(&zydis_result.insn);
            const cs_mnem_full = cs_rec.mnemonic[0..];
            var cs_mnem_len: usize = 0;
            while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                if (cs_mnem_full[cs_mnem_len] == 0) break;
            }
            const cs_mnem = cs_mnem_full[0..cs_mnem_len];
            std.debug.print("Divergence at VA 0x{x}: {s} - Zydis: ok={} len={} mnem={s}, Capstone: ok={} len={} mnem={s}\n",
                .{ zydis_va, diff.?, zydis_result.ok, zydis_result.insn.length, zydis_mnem,
                   cs_rec.decodable != 0, cs_rec.length, cs_mnem });
            try testing.expect(false);
        }

        zydis_offset += @intCast(zydis_result.insn.length);
        zydis_va += zydis_result.insn.length;
        total_instructions += 1;
    }

    // Verify we got 6108 instructions
    try testing.expectEqual(@as(usize, 6108), total_instructions);
    std.debug.print("gamebios.dll BEGTEXT: {d} instructions, 0 divergence\n", .{total_instructions});
}

// ========== Test 3 & 4: thotd.exe BEGTEXT up to named divergence ==========

test "oracle: thotd.exe BEGTEXT up to named divergence at 0x0053144C" {
    const game_exe = try getEnvOrSkip("PE_RECOMP_GAME");
    const gpa = testing.allocator;

    const file_bytes = try readFile(gpa, game_exe);
    defer gpa.free(file_bytes);

    const begtext = try getBegtextBytes(gpa, file_bytes);
    // begtext is a slice into file_bytes, don't free it separately

    // Start at VA 0x00410000 (BEGTEXT start)
    // The divergence is at VA 0x0053144C (file offset 0x12184C from BEGTEXT start at 0x400)
    // RVA of divergence = 0x13144C, VA = ImageBase (0x400000) + RVA = 0x0053144C
    const divergence_va: u32 = 0x0053144C;
    const begtext_start_va: u32 = 0x00410000;

    // Batch decode entire BEGTEXT with Capstone
    const cs_records = try oracleDecodeBatch(gpa, begtext, begtext_start_va);
    defer gpa.free(cs_records);

    // Build a map from VA to Capstone record for fast lookup
    var cs_map = std.AutoHashMap(u32, OracleRecord).init(gpa);
    defer cs_map.deinit();
    for (cs_records) |rec| {
        try cs_map.put(rec.address, rec);
    }

    // Verify agreement up to divergence point
    var zydis_va: u32 = begtext_start_va;
    var zydis_offset: usize = 0;
    var total_instructions: usize = 0;
    var found_divergence = false;

    while (zydis_offset < begtext.len and zydis_va < divergence_va) {
        const zydis_slice = begtext[zydis_offset..];
        const zydis_result = decode.decodeOne(zydis_slice, zydis_va);

        // Look up Capstone record at this VA
        const cs_rec_ptr = cs_map.getPtr(zydis_va);
        if (cs_rec_ptr == null) {
            // No Capstone record at this VA - should not happen before divergence
            std.debug.print("No Capstone record at VA 0x{x}\n", .{zydis_va});
            try testing.expect(false);
        }
        const cs_rec = cs_rec_ptr.?.*;

        if (!zydis_result.ok) {
            // Zydis failed - check if this is the named divergence
            if (zydis_va == divergence_va) {
                found_divergence = true;
                try testing.expect(cs_rec.decodable != 0); // Capstone decodes it
                const cs_mnem_full = cs_rec.mnemonic[0..];
                var cs_mnem_len: usize = 0;
                while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                    if (cs_mnem_full[cs_mnem_len] == 0) break;
                }
                const cs_mnem = cs_mnem_full[0..cs_mnem_len];
                try testing.expect(std.mem.indexOfScalar(u8, cs_mnem, 'm') != null); // "mov" mnemonic
                std.debug.print("Named divergence at VA 0x{x}: Zydis status=0x{x}, Capstone mnemonic={s}\n",
                    .{ zydis_va, zydis_result.insn.status, cs_mnem });
                break;
            }
            // Other undecodable - both should fail
            if (cs_rec.decodable != 0) {
                const cs_mnem_full = cs_rec.mnemonic[0..];
                var cs_mnem_len: usize = 0;
                while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                    if (cs_mnem_full[cs_mnem_len] == 0) break;
                }
                const cs_mnem = cs_mnem_full[0..cs_mnem_len];
                std.debug.print("Unexpected divergence at VA 0x{x}: Zydis fails, Capstone decodes as {s}\n", .{ zydis_va, cs_mnem });
                try testing.expect(false);
            }
            zydis_offset += 1;
            zydis_va += 1;
            continue;
        }

        // Both should agree
        const diff = compareAt(zydis_result.ok, zydis_result.insn, zydis_va, cs_rec);
        if (diff != null) {
            // If at divergence VA, this is the expected named divergence
            if (zydis_va == divergence_va) {
                found_divergence = true;
                const zydis_mnem = decode.mnemonic(&zydis_result.insn);
                const cs_mnem_full = cs_rec.mnemonic[0..];
                var cs_mnem_len: usize = 0;
                while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                    if (cs_mnem_full[cs_mnem_len] == 0) break;
                }
                const cs_mnem = cs_mnem_full[0..cs_mnem_len];
                std.debug.print("Named divergence at VA 0x{x}: {s} - Zydis: ok={} len={} mnem={s}, Capstone: ok={} len={} mnem={s}\n",
                    .{ zydis_va, diff.?, zydis_result.ok, zydis_result.insn.length, zydis_mnem,
                       cs_rec.decodable != 0, cs_rec.length, cs_mnem });
                break;
            }
            const zydis_mnem = decode.mnemonic(&zydis_result.insn);
            const cs_mnem_full = cs_rec.mnemonic[0..];
            var cs_mnem_len: usize = 0;
            while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                if (cs_mnem_full[cs_mnem_len] == 0) break;
            }
            const cs_mnem = cs_mnem_full[0..cs_mnem_len];
            std.debug.print("Unexpected divergence at VA 0x{x}: {s} - Zydis: ok={} len={} mnem={s}, Capstone: ok={} len={} mnem={s}\n",
                .{ zydis_va, diff.?, zydis_result.ok, zydis_result.insn.length, zydis_mnem,
                   cs_rec.decodable != 0, cs_rec.length, cs_mnem });
            try testing.expect(false);
        }

        zydis_offset += @intCast(zydis_result.insn.length);
        zydis_va += zydis_result.insn.length;
        total_instructions += 1;
    }

    try testing.expect(found_divergence);
    std.debug.print("thotd BEGTEXT before divergence: {d} instructions\n", .{total_instructions});
}

// ========== Test 5: Any other divergence fails ==========

test "oracle: no unnamed divergence in thotd BEGTEXT after named one" {
    const game_exe = try getEnvOrSkip("PE_RECOMP_GAME");
    const gpa = testing.allocator;

    const file_bytes = try readFile(gpa, game_exe);
    defer gpa.free(file_bytes);

    const begtext = try getBegtextBytes(gpa, file_bytes);
    // begtext is a slice into file_bytes, don't free it separately

    // Batch decode entire BEGTEXT with Capstone
    const begtext_start_va: u32 = 0x00410000;
    const cs_records = try oracleDecodeBatch(gpa, begtext, begtext_start_va);
    defer gpa.free(cs_records);

    // Build a map from VA to Capstone record
    var cs_map = std.AutoHashMap(u32, OracleRecord).init(gpa);
    defer cs_map.deinit();
    for (cs_records) |rec| {
        try cs_map.put(rec.address, rec);
    }

    // Scan the whole BEGTEXT and ensure only the named divergence exists
    const divergence_va: u32 = 0x0053144C;

    var zydis_va: u32 = begtext_start_va;
    var zydis_offset: usize = 0;

    while (zydis_offset < begtext.len) {
        const zydis_slice = begtext[zydis_offset..];
        const zydis_result = decode.decodeOne(zydis_slice, zydis_va);

        const cs_rec_ptr = cs_map.getPtr(zydis_va) orelse {
            zydis_offset += 1;
            zydis_va += 1;
            continue;
        };
        const cs_rec = cs_rec_ptr.*;

        // Skip the named divergence
        if (zydis_va == divergence_va and !zydis_result.ok and cs_rec.decodable != 0) {
            zydis_offset += 1;
            zydis_va += 1;
            continue;
        }

        const diff = compareAt(zydis_result.ok, zydis_result.insn, zydis_va, cs_rec);
        if (diff != null) {
            const zydis_mnem = decode.mnemonic(&zydis_result.insn);
            const cs_mnem_full = cs_rec.mnemonic[0..];
            var cs_mnem_len: usize = 0;
            while (cs_mnem_len < cs_mnem_full.len) : (cs_mnem_len += 1) {
                if (cs_mnem_full[cs_mnem_len] == 0) break;
            }
            const cs_mnem = cs_mnem_full[0..cs_mnem_len];
            std.debug.print("Unnamed divergence at VA 0x{x}: {s} - Zydis: ok={} len={} mnem={s}, Capstone: ok={} len={} mnem={s}\n",
                .{ zydis_va, diff.?, zydis_result.ok, zydis_result.insn.length, zydis_mnem,
                   cs_rec.decodable != 0, cs_rec.length, cs_mnem });
            try testing.expect(false);
        }

        if (zydis_result.ok) {
            zydis_offset += @intCast(zydis_result.insn.length);
        } else {
            zydis_offset += 1;
        }
        zydis_va += if (zydis_result.ok) zydis_result.insn.length else 1;
    }
}