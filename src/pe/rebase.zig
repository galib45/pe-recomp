//! Build-time rebasing (RT-01). Every HIGHLOW fixup in the `.reloc` directory is applied
//! to a copy of the image bytes, and OptionalHeader.ImageBase is patched to the chosen
//! base. Anything that cannot be rebased exactly is refused with a named error; nothing
//! is skipped silently, because a skipped fixup reads the wrong address at run time.

const std = @import("std");
const pe32 = @import("pe32.zig");
const relocs = @import("relocs.zig");
const testing = std.testing;

/// Offset of ImageBase inside the PE32 optional header.
const image_base_opt_offset: u64 = 28;
/// Offset of the optional header from e_lfanew: PE signature (4) + COFF header (20).
const opt_from_lfanew: u64 = 24;
/// A base must have its low 16 bits clear (64 KB alignment).
const base_align_mask: u32 = 0xFFFF;
const section_align: u64 = 0x1000;
const four_gb: u64 = 1 << 32;
/// Base relocation directory is data directory index 5.
const reloc_dir_index: usize = 5;

pub const RebaseError = error{
    ZeroBase,
    NotAligned,
    ImageTooLarge,
    InvalidImage,
    UnsupportedRelocType,
    NoRelocDirectory,
    NotFileBacked,
    SiteStraddlesSection,
    SiteOutsideFile,
} || relocs.RelocError;

/// One fixed sentence per refusal, naming the condition. No paths, no decoder text.
pub fn reason(err: RebaseError) []const u8 {
    return switch (err) {
        error.ZeroBase => "base is zero",
        error.NotAligned => "base is not 64 KB aligned",
        error.ImageTooLarge => "base plus SizeOfImage is above 4 GB",
        error.InvalidImage => "image header cannot be read for rebasing",
        error.UnsupportedRelocType => "a relocation type other than HIGHLOW is present and the base changes",
        error.NoRelocDirectory => "image has no base relocation directory but the base changes",
        error.NotFileBacked => "HIGHLOW site is in a section with no file bytes (zero-fill)",
        error.SiteStraddlesSection => "HIGHLOW site runs past the end of its section",
        error.SiteOutsideFile => "HIGHLOW site runs past the end of the file",
        error.BlockInvalid => relocs.reason(error.BlockInvalid),
        error.OutOfMemory => relocs.reason(error.OutOfMemory),
    };
}

/// Test-only hook. Production callers never set it.
pub const Options = struct {
    /// Index, in ascending site order, of one HIGHLOW site to leave unapplied. This is the
    /// negative control that proves the shifted-base comparison can fail.
    skip_site: ?usize = null,
};

pub const Rebased = struct {
    /// The rebased copy of the input bytes. Owned; free with `deinit`.
    bytes: []u8,
    /// `new_base` minus the original ImageBase, wrapping. Zero when the base is unchanged.
    delta: u32,
    original_base: u32,
    /// The base the bytes are linked for: the chosen base.
    linked_base: u32,
    /// HIGHLOW fixups applied to the copy (a site skipped by `Options` is not counted).
    highlow_applied: u32,

    pub fn deinit(self: Rebased, gpa: std.mem.Allocator) void {
        gpa.free(self.bytes);
    }
};

/// Rebase with no options. See `rebaseOpts`.
pub fn rebase(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout, new_base: u32) RebaseError!Rebased {
    return rebaseOpts(gpa, bytes, layout, new_base, .{});
}

/// Return a copy of `bytes` linked for `new_base`. Steps: refuse a zero or unaligned base,
/// refuse a base whose image would pass 4 GB, return the copy unchanged when the base is the
/// same, then (when it changes) refuse any non-HIGHLOW relocation or a missing directory,
/// apply `delta` to every HIGHLOW site, and patch ImageBase.
pub fn rebaseOpts(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    layout: pe32.Layout,
    new_base: u32,
    opts: Options,
) RebaseError!Rebased {
    if (new_base == 0) return error.ZeroBase;
    if (new_base & base_align_mask != 0) return error.NotAligned;
    if (@as(u64, new_base) + sizeOfImage(layout) > four_gb) return error.ImageTooLarge;

    const delta: u32 = new_base -% layout.image_base;
    const out = try gpa.dupe(u8, bytes);
    errdefer gpa.free(out);

    var applied: u32 = 0;
    if (delta != 0) {
        try checkRelocTypes(gpa, bytes, layout);
        applied = try applyHighlow(gpa, bytes, out, layout, delta, opts);
        try patchImageBase(out, new_base);
    }
    return .{
        .bytes = out,
        .delta = delta,
        .original_base = layout.image_base,
        .linked_base = new_base,
        .highlow_applied = applied,
    };
}

/// SizeOfImage as the loader computes it: the largest section end, rounded up to a page.
pub fn sizeOfImage(layout: pe32.Layout) u64 {
    var end: u64 = 0;
    for (layout.sections) |s| {
        end = @max(end, @as(u64, s.virtual_address) + pe32.effectiveSectionSize(s));
    }
    return std.mem.alignForward(u64, end, section_align);
}

/// Refuse a changed base unless the image has a relocation directory and only HIGHLOW fixups.
fn checkRelocTypes(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout) RebaseError!void {
    const dir = pe32.directory(layout.dirs, reloc_dir_index);
    if (dir.rva == 0 or dir.size == 0) return error.NoRelocDirectory;
    const counts = try relocs.countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);
    for (counts.other) |c| {
        if (c != 0) return error.UnsupportedRelocType;
    }
}

/// Add `delta` to the 32-bit word at every HIGHLOW site, in ascending site order.
fn applyHighlow(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    out: []u8,
    layout: pe32.Layout,
    delta: u32,
    opts: Options,
) RebaseError!u32 {
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);

    var applied: u32 = 0;
    for (sites, 0..) |rva, idx| {
        if (opts.skip_site) |skip| {
            if (skip == idx) continue;
        }
        const at: usize = @intCast(try siteOffset(layout, bytes.len, rva));
        const word = std.mem.readInt(u32, out[at..][0..4], .little);
        relocs.put32(out, at, word +% delta);
        applied += 1;
    }
    return applied;
}

/// File offset of the 4-byte site at `rva`. Refuses a site that is not in file-backed
/// bytes, runs past its section, or runs past the end of the file.
fn siteOffset(layout: pe32.Layout, file_len: usize, rva: u32) RebaseError!u64 {
    const idx = pe32.sectionForRva(layout.sections, rva) orelse return error.NotFileBacked;
    const sec = layout.sections[idx];
    if (!pe32.hasFileBytes(sec)) return error.NotFileBacked;

    const in_sec: u64 = @as(u64, rva) - sec.virtual_address;
    if (in_sec >= sec.size_of_raw_data) return error.NotFileBacked;
    if (in_sec + 4 > pe32.effectiveSectionSize(sec) or in_sec + 4 > sec.size_of_raw_data) {
        return error.SiteStraddlesSection;
    }

    const off: u64 = pe32.rvaToOffset(layout.sections, rva) orelse return error.NotFileBacked;
    if (off + 4 > file_len) return error.SiteOutsideFile;
    return off;
}

/// Write the chosen base into OptionalHeader.ImageBase of the copy.
fn patchImageBase(out: []u8, new_base: u32) RebaseError!void {
    var diag: pe32.Diag = .{};
    const info = pe32.identify(out, &diag) catch return error.InvalidImage;
    const at: u64 = @as(u64, info.e_lfanew) + opt_from_lfanew + image_base_opt_offset;
    if (at + 4 > out.len) return error.InvalidImage;
    relocs.put32(out, @intCast(at), new_base);
}

// ==== Tests: fixtures are our own synthetic PE32 images, no game bytes ====

/// Image with the `body` sections plus a `.reloc` section at RVA 0x3000 whose
/// bytes `block` sit at file offset `reloc_ptr`. The directory is set to `block`.
fn customImage(gpa: std.mem.Allocator, body: []const pe32.Section, reloc_ptr: u32, block: []const u8) ![]u8 {
    var secs: [3]pe32.Section = undefined;
    @memcpy(secs[0..body.len], body);
    secs[body.len] = .{
        .name = ".reloc",
        .virtual_size = @intCast(block.len),
        .virtual_address = 0x3000,
        .size_of_raw_data = @intCast(block.len),
        .pointer_to_raw_data = reloc_ptr,
        .characteristics = 0x42000040,
    };
    var dirs: [6]pe32.DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[reloc_dir_index] = .{ .rva = 0x3000, .size = @intCast(block.len) };
    const bytes = try pe32.build(gpa, .{
        .sections = secs[0 .. body.len + 1],
        .dirs = &dirs,
        .file_len = @as(usize, reloc_ptr) + block.len,
    });
    @memcpy(bytes[reloc_ptr..][0..block.len], block);
    return bytes;
}

test "rebase (a): a HIGHLOW site in .text gains delta and ImageBase is patched" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 10, .{ .rva = 0x7000, .size = 10 });
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x6400, 0x1000); // page RVA .text
    relocs.put32(bytes, 0x6404, 10);
    relocs.put16(bytes, 0x6408, 0x3100); // HIGHLOW at RVA 0x1100 = file 0x500
    relocs.put32(bytes, 0x500, 0x12345678);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const r = try rebase(gpa, bytes, layout, 0x10000000);
    defer r.deinit(gpa);

    try testing.expectEqual(@as(u32, 0x0FC00000), r.delta);
    try testing.expectEqual(@as(u32, 1), r.highlow_applied);
    try testing.expectEqual(@as(u32, 0x00400000), r.original_base);
    try testing.expectEqual(@as(u32, 0x10000000), r.linked_base);
    try testing.expectEqual(@as(u32, 0x12345678) +% @as(u32, 0x0FC00000), std.mem.readInt(u32, r.bytes[0x500..][0..4], .little));
    // e_lfanew (0x80) + 24 + 28 = 180 is ImageBase.
    try testing.expectEqual(@as(u32, 0x10000000), std.mem.readInt(u32, r.bytes[180..184], .little));
    // The input is not modified.
    try testing.expectEqual(@as(u32, 0x12345678), std.mem.readInt(u32, bytes[0x500..][0..4], .little));
}

test "rebase (b): delta 0 returns identical bytes and applies no fixups" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 10, .{ .rva = 0x7000, .size = 10 });
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x6400, 0x1000);
    relocs.put32(bytes, 0x6404, 10);
    relocs.put16(bytes, 0x6408, 0x3100);
    relocs.put32(bytes, 0x500, 0x12345678);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const r = try rebase(gpa, bytes, layout, 0x00400000);
    defer r.deinit(gpa);

    try testing.expectEqual(@as(u32, 0), r.delta);
    try testing.expectEqual(@as(u32, 0), r.highlow_applied);
    try testing.expectEqualSlices(u8, bytes, r.bytes);
}

test "rebase (c): a zero base is refused with ZeroBase" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 8, .{ .rva = 0x7000, .size = 8 });
    defer gpa.free(bytes);
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.ZeroBase, rebase(gpa, bytes, layout, 0));
}

test "rebase (c): a base that is not 64 KB aligned is refused with NotAligned" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 8, .{ .rva = 0x7000, .size = 8 });
    defer gpa.free(bytes);
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.NotAligned, rebase(gpa, bytes, layout, 0x10001000));
}

test "rebase (c): base plus SizeOfImage above 4 GB is refused with ImageTooLarge" {
    const gpa = testing.allocator;
    // The largest 64 KB-aligned base is 0xFFFF0000, so SizeOfImage must exceed 0x10000.
    // The size check runs before any byte is read, so the bytes can be empty.
    var secs = [_]pe32.SectionInfo{
        .{ .name = ".text", .virtual_size = 0x20000, .virtual_address = 0x1000, .size_of_raw_data = 0x20000, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 },
    };
    var dirs = [_]pe32.DataDirectory{.{ .rva = 0, .size = 0 }};
    const layout = pe32.Layout{ .sections = &secs, .dirs = &dirs, .image_base = 0x00400000, .entry_rva = 0 };
    try testing.expectError(error.ImageTooLarge, rebase(gpa, &.{}, layout, 0xFFFF0000));
}

test "rebase (c): a DIR64 relocation with a changed base is refused with UnsupportedRelocType" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 10, .{ .rva = 0x7000, .size = 10 });
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x6400, 0x1000);
    relocs.put32(bytes, 0x6404, 10);
    relocs.put16(bytes, 0x6408, 0xA100); // type 10 (DIR64)
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.UnsupportedRelocType, rebase(gpa, bytes, layout, 0x10000000));
}

test "rebase (c): a changed base with no relocation directory is refused with NoRelocDirectory" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 8, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.NoRelocDirectory, rebase(gpa, bytes, layout, 0x10000000));
}

test "rebase (c): a HIGHLOW site whose 4 bytes run past its section is refused with SiteStraddlesSection" {
    const gpa = testing.allocator;
    // .text has VirtualSize 0x1002: a site at offset 0xFFF runs 3 bytes past the section.
    const text: pe32.Section = .{ .name = ".text", .virtual_size = 0x1002, .virtual_address = 0x1000, .size_of_raw_data = 0x1002, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 };
    var block: [10]u8 = @splat(0);
    relocs.put32(&block, 0, 0x1000);
    relocs.put32(&block, 4, 10);
    relocs.put16(&block, 8, 0x3FFF); // HIGHLOW at RVA 0x1FFF
    const bytes = try customImage(gpa, &.{text}, 0x1402, &block);
    defer gpa.free(bytes);
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.SiteStraddlesSection, rebase(gpa, bytes, layout, 0x10000000));
}

test "rebase (c): a HIGHLOW site whose file offset is past the bytes is refused with SiteOutsideFile" {
    const gpa = testing.allocator;
    // Hand-built layout: .text claims file offset 0x13F0, so a site at offset 0xFFC lands past a 0x1400-byte file.
    var secs = [_]pe32.SectionInfo{
        .{ .name = ".text", .virtual_size = 0x1000, .virtual_address = 0x1000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0x13F0, .characteristics = 0x60000020 },
        .{ .name = ".reloc", .virtual_size = 10, .virtual_address = 0x3000, .size_of_raw_data = 10, .pointer_to_raw_data = 0x100, .characteristics = 0x42000040 },
    };
    var dirs: [6]pe32.DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[reloc_dir_index] = .{ .rva = 0x3000, .size = 10 };
    const layout = pe32.Layout{ .sections = &secs, .dirs = &dirs, .image_base = 0x00400000, .entry_rva = 0 };
    const bytes = try gpa.alloc(u8, 0x1400);
    defer gpa.free(bytes);
    @memset(bytes, 0);
    relocs.put32(bytes, 0x100, 0x1000);
    relocs.put32(bytes, 0x104, 10);
    relocs.put16(bytes, 0x108, 0x3FFC); // HIGHLOW at RVA 0x1FFC
    try testing.expectError(error.SiteOutsideFile, rebase(gpa, bytes, layout, 0x10000000));
}

test "rebase (d): negative control skips exactly one site and changes only that site's bytes" {
    const gpa = testing.allocator;
    const bytes = try relocs.relocImage(gpa, 14, .{ .rva = 0x7000, .size = 14 });
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x6400, 0x1000);
    relocs.put32(bytes, 0x6404, 14);
    relocs.put16(bytes, 0x6408, 0x3100); // site 0: RVA 0x1100 = file 0x500
    relocs.put16(bytes, 0x640A, 0x3200); // site 1: RVA 0x1200 = file 0x600
    relocs.put16(bytes, 0x640C, 0x0000);
    relocs.put32(bytes, 0x500, 0x11111111);
    relocs.put32(bytes, 0x600, 0x22222222);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const full = try rebase(gpa, bytes, layout, 0x10000000);
    defer full.deinit(gpa);
    const skipped = try rebaseOpts(gpa, bytes, layout, 0x10000000, .{ .skip_site = 0 });
    defer skipped.deinit(gpa);

    try testing.expectEqual(full.highlow_applied - 1, skipped.highlow_applied);
    try testing.expectEqual(@as(u32, 2), full.highlow_applied);
    var differing: usize = 0;
    for (full.bytes, skipped.bytes, 0..) |a, b, i| {
        if (a != b) {
            differing += 1;
            // Only the four bytes of site 0 may differ.
            try testing.expect(i >= 0x500 and i < 0x504);
        }
    }
    // A base change is a multiple of 64 KB, so only the two high bytes of the word move.
    try testing.expectEqual(@as(usize, 2), differing);
}

test "rebase (e): a HIGHLOW site in a zero-fill section is refused with NotFileBacked, not skipped" {
    const gpa = testing.allocator;
    // .bss has no file bytes; the site at RVA 0x2100 would gain delta on the loaded image.
    const text: pe32.Section = .{ .name = ".text", .virtual_size = 0x400, .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 };
    const bss: pe32.Section = .{ .name = ".bss", .virtual_size = 0x1000, .virtual_address = 0x2000, .size_of_raw_data = 0, .pointer_to_raw_data = 0, .characteristics = 0x80 };
    var block: [10]u8 = @splat(0);
    relocs.put32(&block, 0, 0x2000);
    relocs.put32(&block, 4, 10);
    relocs.put16(&block, 8, 0x3100);
    const bytes = try customImage(gpa, &.{ text, bss }, 0x800, &block);
    defer gpa.free(bytes);
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectError(error.NotFileBacked, rebase(gpa, bytes, layout, 0x10000000));
}
