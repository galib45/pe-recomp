const std = @import("std");
const pe32 = @import("pe32.zig");
const testing = std.testing;

/// Longest DLL name read from the file, not counting the NUL terminator.
pub const max_name_len: usize = 256;
/// Upper bound on distinct DLL names. The dedup scan is quadratic, so crafted input stops here.
pub const max_dlls: usize = 4096;

/// IMAGE_IMPORT_DESCRIPTOR is 20 bytes; its Name field is at offset 12.
const import_descriptor_len: u64 = 20;
const import_name_offset: usize = 12;
/// IMAGE_DELAYLOAD_DESCRIPTOR is 32 bytes: Attributes at 0, DllNameRVA at 4.
const delay_descriptor_len: u64 = 32;
const delay_name_offset: usize = 4;
/// Attributes bit 0 set means the descriptor uses RVAs; clear means VAs (not supported).
const delay_rva_form_bit: u32 = 1;

/// The Windows system DLLs that D-07 does not require the toolkit to lift.
pub const system_dlls = [_][]const u8{
    "kernel32.dll", "user32.dll",  "gdi32.dll",  "advapi32.dll", "winmm.dll",
    "ddraw.dll",    "dsound.dll",  "dinput.dll", "msvcrt.dll",   "shell32.dll",
    "comctl32.dll", "ole32.dll",   "oleaut32.dll",
};

pub const Kind = enum { system, required };

/// A DLL name from an import or delay-load table. `name` points into the file bytes.
pub const DllImport = struct {
    name: []const u8,
    kind: Kind,
};

pub const ImportError = error{
    ImportRvaOutOfRange,
    DelayRvaOutOfRange,
    TruncatedImportDirectory,
    TruncatedDelayDirectory,
    NameOutOfRange,
    EmptyName,
    NameTooLong,
    DelayVaFormUnsupported,
    TooManyDlls,
    OutOfMemory,
};

/// The one-line rejection reason for an import error.
pub fn reason(err: ImportError) []const u8 {
    return switch (err) {
        error.ImportRvaOutOfRange => "import directory RVA not in any section",
        error.DelayRvaOutOfRange => "delay-load directory RVA not in any section",
        error.TruncatedImportDirectory => "import directory is truncated",
        error.TruncatedDelayDirectory => "delay-load directory is truncated",
        error.NameOutOfRange => "DLL name is outside the file",
        error.EmptyName => "DLL name is empty",
        error.NameTooLong => "DLL name is longer than 256 bytes",
        error.DelayVaFormUnsupported => "delay-load descriptors use VA form (not supported)",
        error.TooManyDlls => "more than 4096 imported DLL names",
        error.OutOfMemory => "out of memory",
    };
}

pub fn isSystemDll(name: []const u8) bool {
    for (system_dlls) |s| {
        if (std.ascii.eqlIgnoreCase(s, name)) return true;
    }
    return false;
}

/// Read a NUL-terminated DLL name at `rva`. Reads at most 256 bytes and never past the file end.
fn readName(bytes: []const u8, sections: []const pe32.SectionInfo, rva: u32) ImportError![]const u8 {
    const off: usize = pe32.rvaToOffset(sections, rva) orelse return error.NameOutOfRange;
    if (off >= bytes.len) return error.NameOutOfRange;
    // Look for the NUL within 257 bytes: 256 name bytes plus the terminator.
    const window = bytes[off..@min(bytes.len, off + max_name_len + 1)];
    if (std.mem.indexOfScalar(u8, window, 0)) |n| {
        if (n == 0) return error.EmptyName;
        return window[0..n];
    }
    if (window.len == max_name_len + 1) return error.NameTooLong;
    return error.NameOutOfRange;
}

/// Append `name` unless a DLL with the same name (case-insensitive) is already listed.
fn addUnique(gpa: std.mem.Allocator, list: *std.ArrayList(DllImport), name: []const u8) ImportError!void {
    for (list.items) |d| {
        if (std.ascii.eqlIgnoreCase(d.name, name)) return;
    }
    if (list.items.len >= max_dlls) return error.TooManyDlls;
    try list.append(gpa, .{
        .name = name,
        .kind = if (isSystemDll(name)) .system else .required,
    });
}

/// Walk the import directory and record each descriptor's DLL name. Reads only the Name field.
fn walkImports(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    dir: pe32.DataDirectory,
    list: *std.ArrayList(DllImport),
) ImportError!void {
    if (dir.rva == 0 or dir.size == 0) return;
    const start: u64 = pe32.rvaToOffset(sections, dir.rva) orelse return error.ImportRvaOutOfRange;
    const limit: u64 = @min(start + dir.size, bytes.len);
    var pos: u64 = start;
    while (pos < limit) {
        if (pos + import_descriptor_len > limit) return error.TruncatedImportDirectory;
        const p: usize = @intCast(pos);
        const name_rva = std.mem.readInt(u32, bytes[p + import_name_offset ..][0..4], .little);
        if (name_rva == 0) return;
        try addUnique(gpa, list, try readName(bytes, sections, name_rva));
        pos += import_descriptor_len;
    }
}

/// Walk the delay-load directory and record each descriptor's DLL name. Reads only
/// Attributes (to reject the VA form) and DllNameRVA.
fn walkDelay(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    dir: pe32.DataDirectory,
    list: *std.ArrayList(DllImport),
) ImportError!void {
    if (dir.rva == 0 or dir.size == 0) return;
    const start: u64 = pe32.rvaToOffset(sections, dir.rva) orelse return error.DelayRvaOutOfRange;
    const limit: u64 = @min(start + dir.size, bytes.len);
    var pos: u64 = start;
    while (pos < limit) {
        if (pos + delay_descriptor_len > limit) return error.TruncatedDelayDirectory;
        const p: usize = @intCast(pos);
        const name_rva = std.mem.readInt(u32, bytes[p + delay_name_offset ..][0..4], .little);
        // The terminator is an all-zero descriptor, so check its name before Attributes.
        if (name_rva == 0) return;
        const attributes = std.mem.readInt(u32, bytes[p..][0..4], .little);
        if (attributes & delay_rva_form_bit == 0) return error.DelayVaFormUnsupported;
        try addUnique(gpa, list, try readName(bytes, sections, name_rva));
        pos += delay_descriptor_len;
    }
}

/// List the DLL names in the import directory, then the delay-load directory, deduplicated
/// case-insensitively with the first occurrence kept. Only name fields are read; no thunk,
/// IAT entry or delay function entry is touched (Phase 2). The caller frees the slice.
pub fn listDllNames(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    import_dir: pe32.DataDirectory,
    delay_dir: pe32.DataDirectory,
) ImportError![]DllImport {
    var list: std.ArrayList(DllImport) = .empty;
    errdefer list.deinit(gpa);
    try walkImports(gpa, bytes, sections, import_dir, &list);
    try walkDelay(gpa, bytes, sections, delay_dir, &list);
    return list.toOwnedSlice(gpa);
}

test "system_dlls has the thirteen names D-07 starts from" {
    try testing.expectEqual(@as(usize, 13), system_dlls.len);
}

fn put32(b: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, b[off..][0..4], v, .little);
}

fn putStr(b: []u8, off: usize, s: []const u8) void {
    @memcpy(b[off .. off + s.len], s);
}

fn layoutOf(gpa: std.mem.Allocator, bytes: []const u8) !pe32.Layout {
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    return pe32.readLayout(gpa, bytes, info);
}

fn listOf(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout) ImportError![]DllImport {
    return listDllNames(
        gpa,
        bytes,
        layout.sections,
        pe32.directory(layout.dirs, pe32.dir_import),
        pe32.directory(layout.dirs, pe32.dir_delay_import),
    );
}

test "import walk: two import descriptors return both names in order, system then required" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0x2000, .size = 60 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    putStr(bytes, 0x400, "KERNEL32.dll\x00");
    putStr(bytes, 0x420, "GAMELIB.dll\x00");
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x814 + 12, 0x1020);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const list = try listOf(gpa, bytes, layout);
    defer gpa.free(list);
    try testing.expectEqual(@as(usize, 2), list.len);
    try testing.expectEqualStrings("KERNEL32.dll", list[0].name);
    try testing.expectEqual(Kind.system, list[0].kind);
    try testing.expectEqualStrings("GAMELIB.dll", list[1].name);
    try testing.expectEqual(Kind.required, list[1].kind);
}

test "isSystemDll matches the system list case-insensitively and rejects GAMELIB.dll" {
    try testing.expect(isSystemDll("kernel32.dll"));
    try testing.expect(isSystemDll("DDRAW.DLL"));
    try testing.expect(isSystemDll("MSVCRT.dll"));
    try testing.expect(!isSystemDll("GAMELIB.dll"));
    try testing.expectEqual(@as(usize, 13), system_dlls.len);
}

test "import RVA outside every section returns ImportRvaOutOfRange" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0x9000, .size = 40 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.ImportRvaOutOfRange, listOf(gpa, bytes, layout));
}

test "import name RVA past the file end returns NameOutOfRange" {
    const gpa = testing.allocator;
    // .idata raw size 0x100 ends the file at 0x900; the name lands at offset 0xa00.
    const bytes = try pe32.importImage(gpa, 0x100, .{ .rva = 0x2000, .size = 40 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    put32(bytes, 0x800 + 12, 0x2200);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.NameOutOfRange, listOf(gpa, bytes, layout));
}

test "import descriptor table cut by the file end returns TruncatedImportDirectory" {
    const gpa = testing.allocator;
    // .idata raw size 0x30 ends the file at 0x830; the third descriptor (0x828..0x83c) is cut.
    const bytes = try pe32.importImage(gpa, 0x30, .{ .rva = 0x2000, .size = 0x100 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    putStr(bytes, 0x400, "KERNEL32.dll\x00");
    putStr(bytes, 0x420, "GAMELIB.dll\x00");
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x814 + 12, 0x1020);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.TruncatedImportDirectory, listOf(gpa, bytes, layout));
}

test "a DLL name longer than 256 bytes returns NameTooLong" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0x2000, .size = 40 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    @memset(bytes[0x500 .. 0x500 + 300], 'A');
    put32(bytes, 0x800 + 12, 0x1100);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.NameTooLong, listOf(gpa, bytes, layout));
}

test "delay names are listed with their kinds, and a name in both lists is returned once" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0x2000, .size = 40 }, .{ .rva = 0x2080, .size = 96 });
    defer gpa.free(bytes);
    putStr(bytes, 0x460, "DELAYED.dll\x00");
    putStr(bytes, 0x480, "user32.dll\x00");
    // Import list: DELAYED.dll, then the terminator at 0x814.
    put32(bytes, 0x800 + 12, 0x1060);
    // Delay list at 0x880: DELAYED.dll, user32.dll, then a zero terminator.
    put32(bytes, 0x880, 1);
    put32(bytes, 0x880 + 4, 0x1060);
    put32(bytes, 0x8a0, 1);
    put32(bytes, 0x8a0 + 4, 0x1080);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const list = try listOf(gpa, bytes, layout);
    defer gpa.free(list);
    try testing.expectEqual(@as(usize, 2), list.len);
    try testing.expectEqualStrings("DELAYED.dll", list[0].name);
    try testing.expectEqual(Kind.required, list[0].kind);
    try testing.expectEqualStrings("user32.dll", list[1].name);
    try testing.expectEqual(Kind.system, list[1].kind);
}

test "a delay descriptor with Attributes bit 0 clear returns DelayVaFormUnsupported" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0, .size = 0 }, .{ .rva = 0x2080, .size = 64 });
    defer gpa.free(bytes);
    putStr(bytes, 0x400, "GAMELIB.dll\x00");
    put32(bytes, 0x880, 0);
    put32(bytes, 0x880 + 4, 0x1000);
    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.DelayVaFormUnsupported, listOf(gpa, bytes, layout));
}
