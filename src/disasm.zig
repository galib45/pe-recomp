const std = @import("std");
const testing = std.testing;
const pe32 = @import("pe/pe32.zig");
const protect = @import("pe/protect.zig");
const decode = @import("x86/decode.zig");

/// `disasm <hexVA> --len <n> <exe>`: decode exactly N bytes starting at VA.
/// Returns the exit code. Input is opened read-only; nothing is written to it.
pub fn runWith(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    args: []const []const u8,
) u8 {
    // Expected form: <hexVA> --len <n> <exe>
    if (args.len != 4) {
        err.print("disasm: usage: pe-recomp disasm <hexVA> --len <n> <exe>\n", .{}) catch {};
        return 2;
    }
    if (!std.mem.eql(u8, args[1], "--len")) {
        err.print("disasm: usage: pe-recomp disasm <hexVA> --len <n> <exe>\n", .{}) catch {};
        return 2;
    }

    // Parse hexVA (with optional 0x prefix)
    const hex_va_str = args[0];
    const va = parseHexVA(hex_va_str) catch |e| switch (e) {
        error.InvalidFormat => {
            err.print("disasm: invalid hex address '{s}'\n", .{hex_va_str}) catch {};
            return 2;
        },
        error.OutOfRange => {
            err.print("disasm: address '{s}' does not fit in 32 bits\n", .{hex_va_str}) catch {};
            return 2;
        },
    };

    // Parse --len as decimal, capped at 1 MiB
    const len_str = args[2];
    const len = parseLen(len_str) catch |e| switch (e) {
        error.InvalidFormat => {
            err.print("disasm: invalid length '{s}'\n", .{len_str}) catch {};
            return 2;
        },
        error.OutOfRange => {
            err.print("disasm: length '{s}' exceeds 1 MiB limit\n", .{len_str}) catch {};
            return 2;
        },
    };

    const exe_path = args[3];

    // Read the file read-only
    const st = std.Io.Dir.cwd().statFile(io, exe_path, .{}) catch |e| {
        err.print("disasm: {s}: cannot read ({s})\n", .{ exe_path, @errorName(e) }) catch {};
        return 1;
    };
    if (st.kind == .directory) {
        err.print("disasm: {s}: rejected: not a PE file: is a directory\n", .{exe_path}) catch {};
        return 1;
    }

    const bytes = std.Io.Dir.cwd().readFileAlloc(io, exe_path, gpa, .unlimited) catch |e| {
        err.print("disasm: {s}: cannot read ({s})\n", .{ exe_path, @errorName(e) }) catch {};
        return 1;
    };
    defer gpa.free(bytes);

    // Identify as PE32
    var diag: pe32.Diag = .{};
    const info = pe32.identify(bytes, &diag) catch |e| {
        var buf: [160]u8 = undefined;
        err.print("disasm: {s}: rejected: {s}\n", .{ exe_path, pe32.reason(e, diag, &buf) }) catch {};
        return 1;
    };

    // Read layout (includes image_base and entry_rva)
    const layout = pe32.readLayout(gpa, bytes, info) catch |e| {
        err.print("disasm: {s}: rejected: {s}\n", .{ exe_path, pe32.layoutReason(e) }) catch {};
        return 1;
    };
    defer layout.deinit(gpa);

    // Protection check before any decode
    var protect_result: ?protect.CheckResult = null;
    defer if (protect_result) |*r| r.verdict.deinit(gpa);
    protect_result = protect.check(gpa, bytes, layout, &.{}) catch |e| {
        err.print("disasm: {s}: protection check failed: {s}\n", .{ exe_path, @errorName(e) }) catch {};
        return 1;
    };
    if (protect_result.?.verdict.refusal) |refusal| {
        err.print("disasm: {s}: refused: {s} ({s} {s})\n", .{
            exe_path,
            refusal.label,
            @tagName(refusal.kind),
            refusal.name,
        }) catch {};
        return 1;
    }

    // Convert VA to RVA
    if (va < layout.image_base) {
        err.print("disasm: {s}: address 0x{x:0>8} is below image base 0x{x:0>8}\n", .{ exe_path, va, layout.image_base }) catch {};
        return 1;
    }
    const rva = va - layout.image_base;

    // Find section by RVA and get file offset
    const offset = pe32.rvaToOffset(layout.sections, rva) orelse {
        err.print("disasm: 0x{x:0>8} is outside every section\n", .{va}) catch {};
        return 1;
    };

    // Check the whole range lies inside the section's file bytes
    // We need to find which section contains the RVA and verify the range
    var containing_section: ?pe32.SectionInfo = null;
    for (layout.sections) |s| {
        if (rva < s.virtual_address) continue;
        const delta = rva - s.virtual_address;
        if (delta >= pe32.effectiveSectionSize(s)) continue;
        containing_section = s;
        break;
    }
    if (containing_section) |sec| {
        const range_end_rva = rva + len;
        const sec_end_rva = sec.virtual_address + pe32.effectiveSectionSize(sec);
        if (range_end_rva > sec_end_rva) {
            err.print("disasm: {s}: range extends past section '{s}' end\n", .{ exe_path, sec.name }) catch {};
            return 1;
        }
        // Also check that the file bytes exist for the whole range
        const range_end_offset = offset + len;
        if (range_end_offset > sec.pointer_to_raw_data + sec.size_of_raw_data) {
            err.print("disasm: {s}: range extends past section '{s}' file data\n", .{ exe_path, sec.name }) catch {};
            return 1;
        }
        if (sec.pointer_to_raw_data == 0) {
            err.print("disasm: 0x{x:0>8} is in section {s}, which has no file bytes\n", .{va, sec.name}) catch {};
            return 1;
        }
    } else {
        err.print("disasm: 0x{x:0>8} is outside every section\n", .{va}) catch {};
        return 1;
    }

    // Decode loop
    var cursor: usize = 0;
    var current_va = va;
    var decoded_len: usize = 0;
    while (cursor < len) : (cursor += decoded_len) {
        const remaining = len - cursor;
        const slice = bytes[offset + cursor .. offset + cursor + remaining];
        const result = decode.decodeOne(slice, current_va);

        if (!result.ok) {
            // If NO_MORE_DATA and there are remaining bytes, the instruction crosses the range end
            if (result.insn.status == decode.ZYDIS_STATUS_NO_MORE_DATA) {
                err.print("disasm: {s}: instruction at 0x{x:0>8} crosses the --len end\n", .{ exe_path, current_va }) catch {};
                return 1;
            }
            // Format raw bytes of the failing instruction (up to 15 bytes)
            var raw_bytes_buf: [48]u8 = undefined;
            var raw_bytes_idx: usize = 0;
            const fail_slice = bytes[offset + cursor .. offset + cursor + @min(15, remaining)];
            for (fail_slice, 0..) |b, i| {
                if (i > 0) {
                    raw_bytes_buf[raw_bytes_idx] = ' ';
                    raw_bytes_idx += 1;
                }
                const hex_chars = "0123456789abcdef";
                raw_bytes_buf[raw_bytes_idx] = hex_chars[(b >> 4) & 0xF];
                raw_bytes_buf[raw_bytes_idx + 1] = hex_chars[b & 0xF];
                raw_bytes_idx += 2;
            }
            const raw_bytes_str = raw_bytes_buf[0..raw_bytes_idx];
            err.print("disasm: {s}: undecodable at 0x{x:0>8}, bytes {s}, status 0x{x}\n", .{ exe_path, current_va, raw_bytes_str, result.insn.status }) catch {};
            return 1;
        }

        decoded_len = @intCast(result.insn.length);
        if (decoded_len == 0) {
            err.print("disasm: {s}: zero-length instruction at 0x{x:0>8}\n", .{ exe_path, current_va }) catch {};
            return 1;
        }

        // Check if instruction crosses the range end
        if (cursor + decoded_len > len) {
            err.print("disasm: {s}: instruction at 0x{x:0>8} crosses the --len end\n", .{ exe_path, current_va }) catch {};
            return 1;
        }

        // Format output: address (0x + 8 lowercase hex), two spaces, raw bytes (space-separated hex, padded to 24 chars), two spaces, text
        var raw_bytes_buf: [48]u8 = undefined;
        var raw_bytes_idx: usize = 0;
        for (bytes[offset + cursor .. offset + cursor + decoded_len], 0..) |b, i| {
            if (i > 0) {
                raw_bytes_buf[raw_bytes_idx] = ' ';
                raw_bytes_idx += 1;
            }
            const hex_chars = "0123456789abcdef";
            raw_bytes_buf[raw_bytes_idx] = hex_chars[(b >> 4) & 0xF];
            raw_bytes_buf[raw_bytes_idx + 1] = hex_chars[b & 0xF];
            raw_bytes_idx += 2;
        }
        // Pad to 24 chars with spaces
        while (raw_bytes_idx < 24) : (raw_bytes_idx += 1) {
            raw_bytes_buf[raw_bytes_idx] = ' ';
        }
        const raw_bytes_str = raw_bytes_buf[0..24];

        const text = decode.text(&result.insn);
        out.print("0x{x:0>8}  {s}  {s}\n", .{ current_va, raw_bytes_str, text }) catch {};

        current_va += @intCast(decoded_len);
    }

    return 0;
}

fn parseHexVA(s: []const u8) error{InvalidFormat, OutOfRange}!u32 {
    var i: usize = 0;
    if (s.len >= 2 and s[0] == '0' and (s[1] == 'x' or s[1] == 'X')) {
        i = 2;
    }
    if (i == s.len) return error.InvalidFormat;
    var val: u64 = 0;
    while (i < s.len) : (i += 1) {
        const c = s[i];
        var digit: u64 = 0;
        if (c >= '0' and c <= '9') {
            digit = c - '0';
        } else if (c >= 'a' and c <= 'f') {
            digit = c - 'a' + 10;
        } else if (c >= 'A' and c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            return error.InvalidFormat;
        }
        val = (val << 4) | digit;
        if (val > 0xFFFFFFFF) return error.OutOfRange;
    }
    return @intCast(val);
}

fn parseLen(s: []const u8) error{InvalidFormat, OutOfRange}!usize {
    if (s.len == 0) return error.InvalidFormat;
    var val: u64 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return error.InvalidFormat;
        val = val * 10 + (c - '0');
        if (val > 1048576) return error.OutOfRange; // 1 MiB cap
    }
    return @intCast(val);
}

test "disasm prints the instruction at the entry point 0x0057abf2 of thotd" {
    const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
    const game_path = std.mem.span(game_path_ptr);
    const gpa = testing.allocator;
    const io = testing.io;

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();

    const args = [_][]const u8{ "0x0057abf2", "--len", "61", game_path };
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.startsWith(u8, text, "0x0057abf2"));
}

test "parseHexVA parses hex with and without 0x prefix" {
    try testing.expectEqual(@as(u32, 0x0057abf2), try parseHexVA("0x0057abf2"));
    try testing.expectEqual(@as(u32, 0x0057abf2), try parseHexVA("0057abf2"));
    try testing.expectEqual(@as(u32, 0x00401000), try parseHexVA("0x00401000"));
    try testing.expectError(error.InvalidFormat, parseHexVA(""));
    try testing.expectError(error.InvalidFormat, parseHexVA("0x"));
    try testing.expectError(error.InvalidFormat, parseHexVA("0xGHI"));
    try testing.expectError(error.OutOfRange, parseHexVA("0x100000000"));
}

test "parseLen parses decimal and enforces 1 MiB cap" {
    try testing.expectEqual(@as(usize, 64), try parseLen("64"));
    try testing.expectEqual(@as(usize, 1048576), try parseLen("1048576"));
    try testing.expectError(error.InvalidFormat, parseLen(""));
    try testing.expectError(error.InvalidFormat, parseLen("abc"));
    try testing.expectError(error.OutOfRange, parseLen("1048577"));
}
