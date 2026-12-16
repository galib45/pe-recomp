const std = @import("std");
const testing = std.testing;

/// Bytes of the DOS header; anything shorter cannot be a PE file.
pub const dos_header_len = 64;
/// Offset of e_lfanew inside the DOS header.
const e_lfanew_offset = 60;
/// Machine value for 32-bit x86 (std.coff.IMAGE.FILE.MACHINE.I386).
const machine_i386: u16 = 0x14c;
/// Optional-header magic values (std.coff.OptionalHeader.Magic).
const magic_pe32: u16 = 0x10b;
const magic_pe32_plus: u16 = 0x20b;

pub const Info = struct {
    machine: u16,
    magic: u16,
    e_lfanew: u32,
};

/// Values the reason text needs. Filled in by identify before it returns an error.
pub const Diag = struct {
    machine: u16 = 0,
    magic: u16 = 0,
};

pub const IdentifyError = error{
    TooShort,
    MissingMz,
    PeOffsetOutside,
    MissingPeSignature,
    WrongMachine,
    Pe32Plus,
    NotPe32,
};

/// Identify a 32-bit x86 PE image from its bytes. Every read is bounds-checked.
pub fn identify(bytes: []const u8, diag: *Diag) IdentifyError!Info {
    if (bytes.len < dos_header_len) return error.TooShort;
    if (!std.mem.eql(u8, bytes[0..2], "MZ")) return error.MissingMz;

    // u64 arithmetic: e_lfanew is untrusted and e_lfanew + 26 must not wrap.
    // 26 = PE signature (4) + COFF header (20) + optional-header magic (2).
    const e_lfanew: u64 = std.mem.readInt(u32, bytes[e_lfanew_offset..][0..4], .little);
    if (e_lfanew + 26 > bytes.len) return error.PeOffsetOutside;
    const off: usize = @intCast(e_lfanew);

    if (!std.mem.eql(u8, bytes[off .. off + 4], "PE\x00\x00")) return error.MissingPeSignature;

    const machine = std.mem.readInt(u16, bytes[off + 4 ..][0..2], .little);
    diag.machine = machine;
    if (machine != machine_i386) return error.WrongMachine;

    const magic = std.mem.readInt(u16, bytes[off + 24 ..][0..2], .little);
    diag.magic = magic;
    if (magic == magic_pe32_plus) return error.Pe32Plus;
    if (magic != magic_pe32) return error.NotPe32;

    return .{
        .machine = machine,
        .magic = magic,
        .e_lfanew = @intCast(e_lfanew),
    };
}

/// The one-line rejection reason for an identify error. `buf` holds formatted values.
pub fn reason(err: IdentifyError, diag: Diag, buf: []u8) []const u8 {
    return switch (err) {
        error.TooShort => "not a PE file: file is shorter than the DOS header",
        error.MissingMz => "not a PE file: missing MZ signature",
        error.PeOffsetOutside => "not a PE file: PE header offset is outside the file",
        error.MissingPeSignature => "not a PE file: missing PE signature",
        error.WrongMachine => std.fmt.bufPrint(
            buf,
            "not a 32-bit x86 PE file: machine 0x{x} is not 0x14c",
            .{diag.machine},
        ) catch "not a 32-bit x86 PE file",
        error.Pe32Plus => "64-bit PE (PE32+) is not supported",
        error.NotPe32 => std.fmt.bufPrint(
            buf,
            "not a PE file: optional header magic 0x{x} is not PE32 (0x10b)",
            .{diag.magic},
        ) catch "not a PE file: optional header magic is not PE32 (0x10b)",
    };
}

/// Size of the test fixture: DOS header, PE header and a 0xe0-byte optional header.
pub const fixture_len = 376;

/// A PE32-shaped image with the given optional-header magic and machine.
/// Zero sections and zero data directories. Test use only; no game bytes.
pub fn fixture(magic: u16, machine: u16) [fixture_len]u8 {
    var b: [fixture_len]u8 = @splat(0);
    b[0] = 'M';
    b[1] = 'Z';
    std.mem.writeInt(u32, b[e_lfanew_offset..][0..4], 0x80, .little);
    b[128..132].* = .{ 'P', 'E', 0, 0 };
    std.mem.writeInt(u16, b[132..134], machine, .little);
    std.mem.writeInt(u16, b[148..150], 0xe0, .little);
    std.mem.writeInt(u16, b[152..154], magic, .little);
    return b;
}

/// Data directory slot 1 holds the import table.
pub const dir_import: usize = 1;
/// Data directory slot 13 holds the delay-load import table.
pub const dir_delay_import: usize = 13;
/// The Windows loader reads at most this many data directories (min of NumberOfRvaAndSizes and 16).
pub const max_data_directories: usize = 16;

/// One entry of the section table, with its name trimmed of trailing NULs.
/// `name` points into the file bytes, so it lives as long as they do.
pub const SectionInfo = struct {
    name: []const u8,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
};

pub const DataDirectory = struct {
    rva: u32,
    size: u32,
};

pub const Layout = struct {
    sections: []SectionInfo,
    dirs: []DataDirectory,
    image_base: u32,
    entry_rva: u32,

    pub fn deinit(self: Layout, gpa: std.mem.Allocator) void {
        gpa.free(self.sections);
        gpa.free(self.dirs);
    }
};

pub const LayoutError = error{ TruncatedHeader, TruncatedSections, OutOfMemory };

pub fn layoutReason(err: LayoutError) []const u8 {
    return switch (err) {
        error.TruncatedHeader => "optional header data directories are outside the file",
        error.TruncatedSections => "section table or section data is outside the file",
        error.OutOfMemory => "out of memory",
    };
}

fn readU16(bytes: []const u8, at: usize) u16 {
    return std.mem.readInt(u16, bytes[at..][0..2], .little);
}

fn readU32(bytes: []const u8, at: usize) u32 {
    return std.mem.readInt(u32, bytes[at..][0..4], .little);
}

/// Size of a section for RVA mapping. The Watcom linker leaves VirtualSize 0,
/// so fall back to SizeOfRawData (thotd native32.c:349-351).
pub fn effectiveSectionSize(s: SectionInfo) u32 {
    return if (s.virtual_size != 0) s.virtual_size else s.size_of_raw_data;
}

/// Returns true if the section has file bytes (nonzero PointerToRawData and not uninitialized).
pub fn hasFileBytes(s: SectionInfo) bool {
    return s.pointer_to_raw_data != 0 and (s.characteristics & 0x80) == 0;
}

/// Map an RVA to a file offset through the section that contains it, or null if none does.
/// Sections without file bytes (PointerToRawData == 0 or uninitialized-data flag) return null.
pub fn rvaToOffset(sections: []const SectionInfo, rva: u32) ?u32 {
    for (sections) |s| {
        if (rva < s.virtual_address) continue;
        const delta = rva - s.virtual_address;
        if (delta >= effectiveSectionSize(s)) continue;
        if (!hasFileBytes(s)) return null;
        const off = @as(u64, s.pointer_to_raw_data) + delta;
        if (off > std.math.maxInt(u32)) return null;
        return @intCast(off);
    }
    return null;
}

/// Returns the index of the section containing the RVA, or null if in a gap.
pub fn sectionForRva(sections: []const SectionInfo, rva: u32) ?usize {
    for (sections, 0..) |s, i| {
        if (rva < s.virtual_address) continue;
        const delta = rva - s.virtual_address;
        if (delta >= effectiveSectionSize(s)) continue;
        return i;
    }
    return null;
}

/// Returns true if the characteristics indicate executable memory.
pub fn isExecutable(characteristics: u32) bool {
    return (characteristics & 0x20000000) != 0; // IMAGE_SCN_MEM_EXECUTE
}

/// Returns true if the characteristics indicate writable memory.
pub fn isWritable(characteristics: u32) bool {
    return (characteristics & 0x80000000) != 0; // IMAGE_SCN_MEM_WRITE
}

/// The data directory at `index`, or an all-zero entry when the image does not declare it.
pub fn directory(dirs: []const DataDirectory, index: usize) DataDirectory {
    return if (index < dirs.len) dirs[index] else .{ .rva = 0, .size = 0 };
}

/// Read the data directories and the section table. Every offset is checked
/// against the file length with u64 arithmetic before it is read.
/// The returned slices are owned by the caller; free them with Layout.deinit.
pub fn readLayout(gpa: std.mem.Allocator, bytes: []const u8, info: Info) LayoutError!Layout {
    const len: u64 = bytes.len;
    const pe_off: u64 = info.e_lfanew;
    // Optional header starts after the PE signature (4) and COFF header (20).
    const opt: u64 = pe_off + 24;

    // Read AddressOfEntryPoint (optional header offset 16) and ImageBase (optional header offset 28).
    if (opt + 32 > len) return error.TruncatedHeader;
    const entry_rva = readU32(bytes, @intCast(opt + 16));
    const image_base = readU32(bytes, @intCast(opt + 28));

    // NumberOfRvaAndSizes is at optional offset 92; the directory array starts at 96.
    if (opt + 96 > len) return error.TruncatedHeader;
    const declared: usize = readU32(bytes, @intCast(opt + 92));
    const dir_count = @min(declared, max_data_directories);
    if (opt + 96 + 8 * @as(u64, dir_count) > len) return error.TruncatedHeader;

    const dirs = try gpa.alloc(DataDirectory, dir_count);
    errdefer gpa.free(dirs);
    for (dirs, 0..) |*d, i| {
        const at: usize = @intCast(opt + 96 + 8 * @as(u64, i));
        d.* = .{ .rva = readU32(bytes, at), .size = readU32(bytes, at + 4) };
    }

    // NumberOfSections is COFF offset 2; SizeOfOptionalHeader is COFF offset 16.
    const section_count: usize = readU16(bytes, @intCast(pe_off + 6));
    const opt_size: u64 = readU16(bytes, @intCast(pe_off + 20));
    const table: u64 = opt + opt_size;
    if (table + 40 * @as(u64, section_count) > len) return error.TruncatedSections;

    const sections = try gpa.alloc(SectionInfo, section_count);
    errdefer gpa.free(sections);
    for (sections, 0..) |*s, i| {
        const h: usize = @intCast(table + 40 * @as(u64, i));
        const raw_size = readU32(bytes, h + 16);
        const raw_ptr = readU32(bytes, h + 20);
        const characteristics = readU32(bytes, h + 36);
        const is_zero_fill = (raw_ptr == 0) or ((characteristics & 0x80) != 0);
        // Zero-fill sections (PointerToRawData == 0 or uninitialized flag) don't occupy file space
        if (raw_size != 0 and !is_zero_fill and @as(u64, raw_ptr) + raw_size > len) return error.TruncatedSections;
        s.* = .{
            .name = trimName(bytes[h .. h + 8]),
            .virtual_size = readU32(bytes, h + 8),
            .virtual_address = readU32(bytes, h + 12),
            .size_of_raw_data = raw_size,
            .pointer_to_raw_data = raw_ptr,
            .characteristics = characteristics,
        };
    }
    return .{ .sections = sections, .dirs = dirs, .image_base = image_base, .entry_rva = entry_rva };
}

fn trimName(raw: []const u8) []const u8 {
    const end = std.mem.indexOfScalar(u8, raw, 0) orelse raw.len;
    return raw[0..end];
}

/// A section for the test fixture builder.
pub const Section = struct {
    name: []const u8,
    virtual_size: u32 = 0,
    virtual_address: u32 = 0,
    size_of_raw_data: u32 = 0,
    pointer_to_raw_data: u32 = 0,
    characteristics: u32 = 0,
};

/// What the test fixture builder puts in the image. `dirs` sets NumberOfRvaAndSizes.
pub const Spec = struct {
    sections: []const Section = &.{},
    dirs: []const DataDirectory = &.{},
    /// Minimum file length; the image is zero-padded up to it. 0 means header only.
    file_len: usize = 0,
    /// ImageBase at optional header offset 28. Defaults to 0x00400000.
    image_base: u32 = 0x00400000,
    /// AddressOfEntryPoint at optional header offset 16. Defaults to 0.
    entry_rva: u32 = 0,
};

/// Build a PE32 image in memory from `spec`. Test use only; the caller frees the result.
pub fn build(gpa: std.mem.Allocator, spec: Spec) ![]u8 {
    std.debug.assert(spec.dirs.len <= max_data_directories);
    const header_len = fixture_len + 40 * spec.sections.len;
    const b = try gpa.alloc(u8, @max(header_len, spec.file_len));
    @memset(b, 0);
    b[0] = 'M';
    b[1] = 'Z';
    std.mem.writeInt(u32, b[e_lfanew_offset..][0..4], 0x80, .little);
    b[128..132].* = .{ 'P', 'E', 0, 0 };
    std.mem.writeInt(u16, b[132..134], machine_i386, .little);
    std.mem.writeInt(u16, b[134..136], @intCast(spec.sections.len), .little);
    std.mem.writeInt(u16, b[148..150], 0xe0, .little);
    std.mem.writeInt(u16, b[152..154], magic_pe32, .little);
    // AddressOfEntryPoint at optional header offset 16 (file offset 152 + 16 = 168).
    std.mem.writeInt(u32, b[168..172], spec.entry_rva, .little);
    // ImageBase at optional header offset 28 (file offset 152 + 28 = 180).
    std.mem.writeInt(u32, b[180..184], spec.image_base, .little);
    std.mem.writeInt(u32, b[244..248], @intCast(spec.dirs.len), .little);
    for (spec.dirs, 0..) |d, i| {
        std.mem.writeInt(u32, b[248 + 8 * i ..][0..4], d.rva, .little);
        std.mem.writeInt(u32, b[252 + 8 * i ..][0..4], d.size, .little);
    }
    for (spec.sections, 0..) |s, i| {
        const h = fixture_len + 40 * i;
        const n = @min(s.name.len, 8);
        @memcpy(b[h .. h + n], s.name[0..n]);
        std.mem.writeInt(u32, b[h + 8 ..][0..4], s.virtual_size, .little);
        std.mem.writeInt(u32, b[h + 12 ..][0..4], s.virtual_address, .little);
        std.mem.writeInt(u32, b[h + 16 ..][0..4], s.size_of_raw_data, .little);
        std.mem.writeInt(u32, b[h + 20 ..][0..4], s.pointer_to_raw_data, .little);
        // Default characteristics based on section name (Watcom convention)
        var ch: u32 = s.characteristics;
        if (ch == 0) {
            if (std.mem.eql(u8, s.name, ".text") or std.mem.eql(u8, s.name, "BEGTEXT")) {
                ch = 0x60000020; // MEM_EXECUTE | MEM_READ | CNT_CODE
            } else if (std.mem.eql(u8, s.name, ".data") or std.mem.eql(u8, s.name, "DGROUP")) {
                ch = 0xC0000040; // MEM_WRITE | MEM_READ | CNT_INITIALIZED_DATA
            } else if (std.mem.eql(u8, s.name, ".bss")) {
                ch = 0x80; // CNT_UNINITIALIZED_DATA
            }
        }
        std.mem.writeInt(u32, b[h + 36 ..][0..4], ch, .little);
    }
    return b;
}

/// Import-walk fixture: `.text` at RVA 0x1000 (file 0x400, 0x400 bytes, holds DLL names) and
/// `.idata` at RVA 0x2000 (file 0x800, `idata_raw` bytes). Slot 1 is `import`, slot 13 is `delay`.
pub fn importImage(gpa: std.mem.Allocator, idata_raw: u32, import: DataDirectory, delay: DataDirectory) ![]u8 {
    var dirs: [14]DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[dir_import] = import;
    dirs[dir_delay_import] = delay;
    const text: Section = .{ .name = ".text", .virtual_size = 0x400, .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 };
    const idata: Section = .{ .name = ".idata", .virtual_size = 0x400, .virtual_address = 0x2000, .size_of_raw_data = idata_raw, .pointer_to_raw_data = 0x800 };
    return build(gpa, .{
        .sections = &.{ text, idata },
        .dirs = &dirs,
        .file_len = 0x800 + @as(usize, idata_raw),
    });
}

test "identify accepts a PE32 image with machine 0x14c and magic 0x10b" {
    const bytes = fixture(magic_pe32, machine_i386);
    var diag: Diag = .{};
    const info = try identify(&bytes, &diag);
    try testing.expectEqual(@as(u16, 0x14c), info.machine);
    try testing.expectEqual(@as(u16, 0x10b), info.magic);
    try testing.expectEqual(@as(u32, 0x80), info.e_lfanew);
}

test "identify rejects a 10-byte file as shorter than the DOS header" {
    const bytes: [10]u8 = @splat(0);
    var diag: Diag = .{};
    try testing.expectError(error.TooShort, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: file is shorter than the DOS header",
        reason(error.TooShort, diag, &buf),
    );
}

test "identify rejects a 64-byte file without MZ as missing MZ signature" {
    const bytes: [64]u8 = @splat(0);
    var diag: Diag = .{};
    try testing.expectError(error.MissingMz, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: missing MZ signature",
        reason(error.MissingMz, diag, &buf),
    );
}

test "identify rejects an e_lfanew beyond the file as PE header offset outside the file" {
    var bytes: [64]u8 = @splat(0);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    std.mem.writeInt(u32, bytes[60..64], 0x1000, .little);
    var diag: Diag = .{};
    try testing.expectError(error.PeOffsetOutside, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: PE header offset is outside the file",
        reason(error.PeOffsetOutside, diag, &buf),
    );
}

test "identify rejects a valid MZ and e_lfanew with no PE signature" {
    var bytes = fixture(magic_pe32, machine_i386);
    bytes[128] = 0;
    var diag: Diag = .{};
    try testing.expectError(error.MissingPeSignature, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: missing PE signature",
        reason(error.MissingPeSignature, diag, &buf),
    );
}

test "identify rejects machine 0x8664 as not 32-bit x86" {
    const bytes = fixture(magic_pe32, 0x8664);
    var diag: Diag = .{};
    try testing.expectError(error.WrongMachine, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a 32-bit x86 PE file: machine 0x8664 is not 0x14c",
        reason(error.WrongMachine, diag, &buf),
    );
}

test "identify rejects magic 0x20b as 64-bit PE32+" {
    const bytes = fixture(magic_pe32_plus, machine_i386);
    var diag: Diag = .{};
    try testing.expectError(error.Pe32Plus, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "64-bit PE (PE32+) is not supported",
        reason(error.Pe32Plus, diag, &buf),
    );
}

test "identify rejects magic 0x107 as not PE32" {
    const bytes = fixture(0x107, machine_i386);
    var diag: Diag = .{};
    try testing.expectError(error.NotPe32, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: optional header magic 0x107 is not PE32 (0x10b)",
        reason(error.NotPe32, diag, &buf),
    );
}

test "sections: a two-section fixture returns .text then .idata in table order" {
    const gpa = testing.allocator;
    const text: Section = .{ .name = ".text", .virtual_size = 0x400, .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 };
    const idata: Section = .{ .name = ".idata", .virtual_size = 0x400, .virtual_address = 0x2000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x800 };
    const bytes = try build(gpa, .{ .sections = &.{ text, idata }, .file_len = 0xc00 });
    defer gpa.free(bytes);
    var diag: Diag = .{};
    const info = try identify(bytes, &diag);
    const layout = try readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), layout.sections.len);
    try testing.expectEqualStrings(".text", layout.sections[0].name);
    try testing.expectEqualStrings(".idata", layout.sections[1].name);
    try testing.expectEqual(@as(u32, 0x2000), layout.sections[1].virtual_address);
}

test "effectiveSectionSize uses VirtualSize when non-zero and SizeOfRawData when it is zero" {
    const watcom: SectionInfo = .{ .name = ".text", .virtual_size = 0, .virtual_address = 0, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0, .characteristics = 0 };
    try testing.expectEqual(@as(u32, 0x400), effectiveSectionSize(watcom));
    var sized = watcom;
    sized.virtual_size = 0x500;
    try testing.expectEqual(@as(u32, 0x500), effectiveSectionSize(sized));
}

test "rvaToOffset maps an RVA inside a section to its file offset and misses outside it" {
    const secs = [_]SectionInfo{.{ .name = ".text", .virtual_size = 0x400, .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 }};
    try testing.expectEqual(@as(?u32, 0x410), rvaToOffset(&secs, 0x1010));
    try testing.expectEqual(@as(?u32, null), rvaToOffset(&secs, 0x1400));
}

test "a section whose raw range exceeds the file is rejected with TruncatedSections" {
    const gpa = testing.allocator;
    const text: Section = .{ .name = ".text", .virtual_size = 0x400, .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 };
    const bytes = try build(gpa, .{ .sections = &.{text} });
    defer gpa.free(bytes);
    var diag: Diag = .{};
    const info = try identify(bytes, &diag);
    try testing.expectError(error.TruncatedSections, readLayout(gpa, bytes, info));
}

test "data directories: 16 entries with import at 1 and delay at 13; a zero count gives none" {
    const gpa = testing.allocator;
    var dirs: [16]DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[dir_import] = .{ .rva = 0x2000, .size = 0x50 };
    dirs[dir_delay_import] = .{ .rva = 0x2080, .size = 0x60 };
    const bytes = try build(gpa, .{ .dirs = &dirs });
    defer gpa.free(bytes);
    var diag: Diag = .{};
    const info = try identify(bytes, &diag);
    const layout = try readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);
    try testing.expectEqual(@as(usize, 16), layout.dirs.len);
    try testing.expectEqual(@as(u32, 0x2000), layout.dirs[dir_import].rva);
    try testing.expectEqual(@as(u32, 0x50), layout.dirs[dir_import].size);
    try testing.expectEqual(@as(u32, 0x2080), layout.dirs[dir_delay_import].rva);

    const none = try build(gpa, .{});
    defer gpa.free(none);
    const info0 = try identify(none, &diag);
    const layout0 = try readLayout(gpa, none, info0);
    defer layout0.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), layout0.dirs.len);
    try testing.expectEqual(@as(u32, 0), directory(layout0.dirs, dir_import).rva);
    try testing.expectEqual(@as(u32, 0), directory(layout0.dirs, dir_delay_import).size);
}

test "a section count of 0xFFFF in a 512-byte file is rejected with TruncatedSections" {
    var big: [512]u8 = @splat(0);
    const f = fixture(magic_pe32, machine_i386);
    @memcpy(big[0..fixture_len], f[0..]);
    std.mem.writeInt(u16, big[134..136], 0xffff, .little);
    var diag: Diag = .{};
    const info = try identify(&big, &diag);
    try testing.expectError(error.TruncatedSections, readLayout(testing.allocator, &big, info));
}

// ==== Phase 2 Task 1: Zero-fill rule, section characteristics, sectionForRva ====

test "hasFileBytes returns false for section with PointerToRawData 0" {
    const s = SectionInfo{
        .name = ".bss",
        .virtual_size = 0x1000,
        .virtual_address = 0x870000,
        .size_of_raw_data = 0x1000,
        .pointer_to_raw_data = 0,
        .characteristics = 0,
    };
    try testing.expect(!hasFileBytes(s));
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x870000) == null);
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x870500) == null);
}

test "hasFileBytes returns false for section with IMAGE_SCN_CNT_UNINITIALIZED_DATA flag" {
    const s = SectionInfo{
        .name = ".bss",
        .virtual_size = 0x1000,
        .virtual_address = 0x870000,
        .size_of_raw_data = 0x1000,
        .pointer_to_raw_data = 0x400,
        .characteristics = 0x80,
    };
    try testing.expect(!hasFileBytes(s));
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x870000) == null);
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x870500) == null);
}

test "ordinary section maps RVA to file offset as before" {
    const s = SectionInfo{
        .name = ".text",
        .virtual_size = 0x1000,
        .virtual_address = 0x1000,
        .size_of_raw_data = 0x1000,
        .pointer_to_raw_data = 0x400,
        .characteristics = 0x60000020,
    };
    try testing.expect(hasFileBytes(s));
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x1000) == 0x400);
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x1500) == 0x900);
    try testing.expect(rvaToOffset(&[_]SectionInfo{s}, 0x2000) == null);
}

test "sectionForRva returns index of section containing RVA and null for gap" {
    const secs = [_]SectionInfo{
        .{ .name = ".text", .virtual_size = 0x1000, .virtual_address = 0x1000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 },
        .{ .name = ".data", .virtual_size = 0x1000, .virtual_address = 0x3000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0x1400, .characteristics = 0xC0000040 },
    };
    try testing.expect(sectionForRva(&secs, 0x1000) == 0);
    try testing.expect(sectionForRva(&secs, 0x1500) == 0);
    try testing.expect(sectionForRva(&secs, 0x3000) == 1);
    try testing.expect(sectionForRva(&secs, 0x3500) == 1);
    try testing.expect(sectionForRva(&secs, 0x2000) == null);
    try testing.expect(sectionForRva(&secs, 0x4000) == null);
}

test "isExecutable and isWritable from characteristics" {
    const exec_only = @as(u32, 0x60000020); // MEM_EXECUTE | MEM_READ | CNT_CODE
    const write_only = @as(u32, 0xC0000040); // MEM_WRITE | MEM_READ | CNT_INITIALIZED_DATA
    try testing.expect(isExecutable(exec_only));
    try testing.expect(!isExecutable(write_only));
    try testing.expect(isWritable(write_only));
    try testing.expect(!isWritable(exec_only));
    try testing.expect(!isExecutable(0));
    try testing.expect(!isWritable(0));
}

test "readLayout exposes characteristics of each section" {
    const gpa = testing.allocator;
    const text: Section = .{ .name = ".text", .virtual_size = 0x1000, .virtual_address = 0x1000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0x400 };
    const data: Section = .{ .name = ".data", .virtual_size = 0x1000, .virtual_address = 0x3000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0x1400 };
    const bss: Section = .{ .name = ".bss", .virtual_size = 0x1000, .virtual_address = 0x5000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0 };
    const bytes = try build(gpa, .{
        .sections = &.{ text, data, bss },
        .file_len = 0x3400,
    });
    defer gpa.free(bytes);
    var diag: Diag = .{};
    const info = try identify(bytes, &diag);
    const layout = try readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);
    try testing.expect(layout.sections[0].characteristics == 0x60000020); // .text default
    try testing.expect(layout.sections[1].characteristics == 0xC0000040); // .data default
    try testing.expect(layout.sections[2].characteristics == 0x80); // .bss gets uninitialized flag
}
