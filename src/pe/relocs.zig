const std = @import("std");
const pe32 = @import("pe32.zig");
const testing = std.testing;

/// Relocation type constants (PE COFF base relocation types)
pub const RelocType = enum(u4) {
    ABSOLUTE = 0,
    HIGH = 1,
    LOW = 2,
    HIGHLOW = 3,
    HIGHADJ = 4,
    MIPS_JMPADDR = 5,
    MIPS_JMPADDR16 = 6,
    IA64_IMM64 = 7,
    DIR64 = 10,
};

/// Result of counting relocations
pub const RelocCounts = struct {
    /// Total HIGHLOW relocations across all sections
    highlow_total: u32 = 0,
    /// Per-section HIGHLOW counts (in section table order)
    per_section: []u32,
    /// Counts for other relocation types (indexed by type 0-15)
    other: [16]u32 = undefined,
    /// HIGHLOW relocations that target no section
    unmapped: u32 = 0,

    pub fn deinit(self: RelocCounts, gpa: std.mem.Allocator) void {
        gpa.free(self.per_section);
    }

    pub fn init(gpa: std.mem.Allocator, section_count: usize) RelocError!RelocCounts {
        const per_section = try gpa.alloc(u32, section_count);
        errdefer gpa.free(per_section);
        @memset(per_section, 0);
        var other: [16]u32 = undefined;
        @memset(&other, 0);
        return .{
            .highlow_total = 0,
            .per_section = per_section,
            .other = other,
            .unmapped = 0,
        };
    }
};

pub const RelocError = error{
    BlockInvalid,
    OutOfMemory,
};

/// The one-line rejection reason for a relocation error.
pub fn reason(err: RelocError) []const u8 {
    return switch (err) {
        error.BlockInvalid => "relocation block is invalid",
        error.OutOfMemory => "out of memory",
    };
}

/// Count relocations in the base relocation directory (data directory index 5).
/// Walks blocks: each block has 4-byte page RVA, 4-byte block size, then (BlockSize-8)/2 u16 entries.
/// Type is top 4 bits, offset is low 12 bits. Type 0 (ABSOLUTE) is skipped.
/// For HIGHLOW (type 3), target RVA = page RVA + offset; section found via sectionForRva.
/// Other types counted in other[]. BlockSize < 8 or past directory end returns error.BlockInvalid.
/// Walk every relocation block and entry, with the bounds checks that make a
/// malformed block an error. Each HIGHLOW entry goes to `visitor.highlow` with its
/// target RVA (`page_rva +% offset`); each other type 1..15 goes to
/// `visitor.other`. ABSOLUTE entries (type 0) reach neither. Shared by
/// `countRelocations` and `highlowSites` so both see the same sites.
fn walkBlocks(bytes: []const u8, layout: pe32.Layout, visitor: anytype) RelocError!void {
    const reloc_dir = pe32.directory(layout.dirs, 5); // Base relocation table
    if (reloc_dir.rva == 0 or reloc_dir.size == 0) return;

    const start: u64 = pe32.rvaToOffset(layout.sections, reloc_dir.rva) orelse return error.OutOfMemory;
    const limit: u64 = @min(start + reloc_dir.size, bytes.len);
    if (start >= limit) return;

    var pos: u64 = start;
    while (pos < limit) {
        if (pos + 8 > limit) return error.BlockInvalid;
        const page_rva = std.mem.readInt(u32, bytes[@intCast(pos)..][0..4], .little);
        const block_size = std.mem.readInt(u32, bytes[@intCast(pos + 4)..][0..4], .little);

        if (block_size < 8) return error.BlockInvalid;
        if (pos + block_size > limit) return error.BlockInvalid;

        const entry_count = (block_size - 8) / 2;
        var entry_pos: u64 = pos + 8;
        var i: u32 = 0;
        while (i < entry_count) : (i += 1) {
            if (entry_pos + 2 > limit) return error.BlockInvalid;
            const entry = std.mem.readInt(u16, bytes[@intCast(entry_pos)..][0..2], .little);
            entry_pos += 2;

            const reloc_type = entry >> 12;
            const offset = entry & 0xFFF;

            if (reloc_type == 0) continue; // ABSOLUTE - skip

            if (reloc_type == 3) { // HIGHLOW
                try visitor.highlow(page_rva +% offset);
            } else if (reloc_type < 16) {
                try visitor.other(reloc_type);
            }
        }

        pos += block_size;
    }
}

/// Counts HIGHLOW sites per section (and unmapped), other types by number.
const CountVisitor = struct {
    counts: *RelocCounts,
    sections: []const pe32.SectionInfo,

    fn highlow(self: *CountVisitor, target_rva: u32) RelocError!void {
        self.counts.highlow_total += 1;
        if (pe32.sectionForRva(self.sections, target_rva)) |idx| {
            self.counts.per_section[idx] += 1;
        } else {
            self.counts.unmapped += 1;
        }
    }

    fn other(self: *CountVisitor, reloc_type: u16) RelocError!void {
        self.counts.other[reloc_type] += 1;
    }
};

/// Count relocations in the base relocation directory (data directory index 5).
/// Walks blocks: each block has 4-byte page RVA, 4-byte block size, then (BlockSize-8)/2 u16 entries.
/// Type is top 4 bits, offset is low 12 bits. Type 0 (ABSOLUTE) is skipped.
/// For HIGHLOW (type 3), target RVA = page RVA + offset; section found via sectionForRva.
/// Other types counted in other[]. BlockSize < 8 or past directory end returns error.BlockInvalid.
pub fn countRelocations(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    layout: pe32.Layout,
) RelocError!RelocCounts {
    var counts = try RelocCounts.init(gpa, layout.sections.len);
    errdefer counts.deinit(gpa);

    var visitor = CountVisitor{ .counts = &counts, .sections = layout.sections };
    try walkBlocks(bytes, layout, &visitor);
    return counts;
}

/// Collects the RVA of every HIGHLOW site, in block order.
const SiteCollector = struct {
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u32),

    fn highlow(self: *SiteCollector, target_rva: u32) RelocError!void {
        try self.list.append(self.gpa, target_rva);
    }

    fn other(_: *SiteCollector, _: u16) RelocError!void {}
};

fn lessU32(_: void, a: u32, b: u32) bool {
    return a < b;
}

/// Every HIGHLOW site RVA in the relocation directory, sorted ascending. The
/// length equals `countRelocations(...).highlow_total` for the same image. An image
/// without a relocation directory gives an empty slice. The caller frees the slice.
pub fn highlowSites(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout) RelocError![]u32 {
    var list: std.ArrayList(u32) = .empty;
    errdefer list.deinit(gpa);

    var collector = SiteCollector{ .gpa = gpa, .list = &list };
    try walkBlocks(bytes, layout, &collector);
    std.mem.sort(u32, list.items, {}, lessU32);
    return list.toOwnedSlice(gpa);
}

// ==== Phase 2 Task 2: HIGHLOW relocation counts per section ====

pub fn put32(b: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, b[off..][0..4], v, .little);
}

pub fn put16(b: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, b[off..][0..2], v, .little);
}

pub fn layoutOf(gpa: std.mem.Allocator, bytes: []const u8) !pe32.Layout {
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    return pe32.readLayout(gpa, bytes, info);
}

/// A PE32 image with .text (RVA 0x1000, file 0x400), .data (RVA 0x5000, file 0x4400)
/// and a .reloc section at RVA 0x7000 (file 0x6400) holding `reloc_raw` bytes. The
/// base relocation directory is `reloc_dir`; the caller fills the block bytes.
pub fn relocImage(gpa: std.mem.Allocator, reloc_raw: u32, reloc_dir: pe32.DataDirectory) ![]u8 {
    var dirs: [16]pe32.DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[5] = reloc_dir; // base relocation table at index 5
    const text: pe32.Section = .{ .name = ".text", .virtual_size = 0x4000, .virtual_address = 0x1000, .size_of_raw_data = 0x4000, .pointer_to_raw_data = 0x400 };
    const data: pe32.Section = .{ .name = ".data", .virtual_size = 0x2000, .virtual_address = 0x5000, .size_of_raw_data = 0x2000, .pointer_to_raw_data = 0x4400 };
    const reloc: pe32.Section = .{ .name = ".reloc", .virtual_size = reloc_raw, .virtual_address = 0x7000, .size_of_raw_data = reloc_raw, .pointer_to_raw_data = 0x6400 };
    // Add extra padding to file_len to accommodate writes at the end of reloc section
    return pe32.build(gpa, .{
        .sections = &.{ text, data, reloc },
        .dirs = &dirs,
        .file_len = 0x6400 + @as(usize, reloc_raw) + 16,
    });
}

test "block with two HIGHLOW in section A and one in section B returns per-section counts" {
    const gpa = testing.allocator;
    // .text at RVA 0x1000, size 0x4000
    // .data at RVA 0x5000, size 0x2000
    // Reloc block at page RVA 0x1000 (for .text), block size 14 (8 + 3 entries * 2)
    // Entries: type 3 offset 0x100, type 3 offset 0x200, then page RVA 0x5000, block size 10 (8 + 1 entry * 2), entry type 3 offset 0x300
    const reloc_bytes = 14 + 10; // two blocks
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    // Block 1: page RVA 0x1000, block size 14
    put32(bytes, 0x6400, 0x1000); // page RVA
    put32(bytes, 0x6404, 14);     // block size
    put16(bytes, 0x6408, 0x3100); // type 3 (HIGHLOW), offset 0x100
    put16(bytes, 0x640A, 0x3200); // type 3 (HIGHLOW), offset 0x200
    put16(bytes, 0x640C, 0x0000); // padding ABSOLUTE

    // Block 2: page RVA 0x5000, block size 10
    put32(bytes, 0x640E, 0x5000); // page RVA
    put32(bytes, 0x6412, 10);     // block size
    put16(bytes, 0x6416, 0x3300); // type 3 (HIGHLOW), offset 0x300
    put16(bytes, 0x6418, 0x0000); // padding ABSOLUTE

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const counts = try countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);

    try testing.expectEqual(@as(u32, 3), counts.highlow_total);
    try testing.expectEqual(@as(u32, 2), counts.per_section[0]); // .text (index 0)
    try testing.expectEqual(@as(u32, 1), counts.per_section[1]); // .data (index 1)
    try testing.expectEqual(@as(u32, 0), counts.per_section[2]); // .reloc (index 2)
    try testing.expectEqual(@as(u32, 0), counts.unmapped);
}

test "ABSOLUTE entry (type 0) is skipped and not counted" {
    const gpa = testing.allocator;
    const reloc_bytes = 10; // 8 + 1 entry
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000); // page RVA
    put32(bytes, 0x6404, 10);     // block size
    put16(bytes, 0x6408, 0x0100); // type 0 (ABSOLUTE), offset 0x100

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const counts = try countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);

    try testing.expectEqual(@as(u32, 0), counts.highlow_total);
    try testing.expectEqual(@as(u32, 0), counts.per_section[0]);
    try testing.expectEqual(@as(u32, 0), counts.unmapped);
}

test "DIR64 entry (type 10) counted in other[10], not in highlow" {
    const gpa = testing.allocator;
    const reloc_bytes = 10;
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 10);
    put16(bytes, 0x6408, 0xA100); // type 10 (DIR64), offset 0x100

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const counts = try countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);

    try testing.expectEqual(@as(u32, 0), counts.highlow_total);
    try testing.expectEqual(@as(u32, 1), counts.other[10]);
    try testing.expectEqual(@as(u32, 0), counts.other[3]);
}

test "block with BlockSize 6 (below 8) returns error.BlockInvalid" {
    const gpa = testing.allocator;
    const reloc_bytes = 8;
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 6); // BlockSize < 8

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    try testing.expectError(error.BlockInvalid, countRelocations(gpa, bytes, layout));
}

test "block with BlockSize past directory end returns error.BlockInvalid" {
    const gpa = testing.allocator;
    const reloc_bytes = 12; // directory only has 12 bytes
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 20); // BlockSize > directory size

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    try testing.expectError(error.BlockInvalid, countRelocations(gpa, bytes, layout));
}

test "HIGHLOW target in no section increments unmapped, not any section" {
    const gpa = testing.allocator;
    const reloc_bytes = 10;
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x9000); // page RVA in no section
    put32(bytes, 0x6404, 10);
    put16(bytes, 0x6408, 0x3100); // type 3 (HIGHLOW), offset 0x100

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const counts = try countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);

    try testing.expectEqual(@as(u32, 1), counts.highlow_total);
    try testing.expectEqual(@as(u32, 0), counts.per_section[0]);
    try testing.expectEqual(@as(u32, 1), counts.unmapped);
}

test "thotd relocation counts match expectations (env-gated)" {
    const gpa = testing.allocator;
    const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
    const game_path = std.mem.span(game_path_ptr);
    const io = testing.io;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, game_path, gpa, .unlimited);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    const counts = try countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);

    try testing.expectEqual(@as(u32, 50632), counts.highlow_total);

    const sites = try highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    try testing.expectEqual(@as(usize, 50632), sites.len);
    try testing.expectEqual(counts.highlow_total, @as(u32, @intCast(sites.len)));

    // Find BEGTEXT and DGROUP section indices
    var begtext_idx: ?usize = null;
    var dgroup_idx: ?usize = null;
    for (layout.sections, 0..) |s, i| {
        if (std.mem.eql(u8, s.name, "BEGTEXT")) begtext_idx = i;
        if (std.mem.eql(u8, s.name, "DGROUP")) dgroup_idx = i;
    }

    if (begtext_idx) |idx| {
        try testing.expectEqual(@as(u32, 28902), counts.per_section[idx]);
    }
    if (dgroup_idx) |idx| {
        try testing.expectEqual(@as(u32, 21730), counts.per_section[idx]);
    }

    // All other types should be 0 for thotd
    var other_total: u32 = 0;
    for (counts.other) |c| other_total += c;
    try testing.expectEqual(@as(u32, 0), other_total);
}

test "block with BlockSize 0 returns error.BlockInvalid and does not loop" {
    const gpa = testing.allocator;
    const reloc_bytes = 8;
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 0); // BlockSize = 0

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    try testing.expectError(error.BlockInvalid, countRelocations(gpa, bytes, layout));
}

test "highlowSites (A1): length equals highlow_total on the synthetic image" {
    const gpa = testing.allocator;
    const reloc_bytes = 14 + 10; // same two blocks as the per-section test
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 14);
    put16(bytes, 0x6408, 0x3100);
    put16(bytes, 0x640A, 0x3200);
    put16(bytes, 0x640C, 0x0000);
    put32(bytes, 0x640E, 0x5000);
    put32(bytes, 0x6412, 10);
    put16(bytes, 0x6416, 0x3300);
    put16(bytes, 0x6418, 0x0000);

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const counts = try countRelocations(gpa, bytes, layout);
    defer counts.deinit(gpa);
    const sites = try highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);

    try testing.expectEqual(@as(usize, 3), sites.len);
    try testing.expectEqual(counts.highlow_total, @as(u32, @intCast(sites.len)));
    try testing.expectEqualSlices(u32, &.{ 0x1100, 0x1200, 0x5300 }, sites);
}

test "highlowSites (A2): RVAs are strictly ascending when blocks are out of order" {
    const gpa = testing.allocator;
    const reloc_bytes = 10 + 14;
    const bytes = try relocImage(gpa, reloc_bytes, .{ .rva = 0x7000, .size = reloc_bytes });
    defer gpa.free(bytes);

    // Block 1 at page 0x5000 first (one site, 0x5300); block 2 at page 0x1000 second (sites 0x1200, 0x1100).
    put32(bytes, 0x6400, 0x5000);
    put32(bytes, 0x6404, 10);
    put16(bytes, 0x6408, 0x3300);
    put32(bytes, 0x640A, 0x1000);
    put32(bytes, 0x640E, 14);
    put16(bytes, 0x6412, 0x3200);
    put16(bytes, 0x6414, 0x3100);
    put16(bytes, 0x6416, 0x0000);

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const sites = try highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);

    try testing.expectEqualSlices(u32, &.{ 0x1100, 0x1200, 0x5300 }, sites);
    var k: usize = 1;
    while (k < sites.len) : (k += 1) {
        try testing.expect(sites[k - 1] < sites[k]);
    }
}

test "highlowSites on an image without a relocation directory is empty" {
    const gpa = testing.allocator;
    const bytes = try relocImage(gpa, 8, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    const sites = try highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    try testing.expectEqual(@as(usize, 0), sites.len);
}

test "highlowSites rejects a BlockSize 6 block with error.BlockInvalid" {
    const gpa = testing.allocator;
    const bytes = try relocImage(gpa, 8, .{ .rva = 0x7000, .size = 8 });
    defer gpa.free(bytes);

    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 6);

    const layout = try layoutOf(gpa, bytes);
    defer layout.deinit(gpa);

    try testing.expectError(error.BlockInvalid, highlowSites(gpa, bytes, layout));
}
