//! Data inside `.text`, found without decoding (Phase 3, D-01, D-02, D-05, D-06).
//!
//! A jump table in `.text` is a run of relocated words that each store a code address,
//! 4 bytes apart. `findRuns` finds the runs from the HIGHLOW sites alone. `readTable`
//! reads one table from its start. `codeSitePointers` classifies the relocated words in
//! `.text` that are not table entries: a code address is a data_ptr start, and any other
//! stored value is a D-02 rejection.
//!
//! Sites and runs are RVAs, as `relocs.highlowSites` returns them. Code ranges and table
//! starts are VAs (`image_base` + RVA), as `discover` uses them. The section table is
//! passed as a slice (the only part of `pe32.Layout` these functions read).

const std = @import("std");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");

/// A run needs at least this many consecutive relocated code-address sites. This is a
/// discretion default from RESEARCH: every measured thotd run is 4 or longer.
pub const min_run_sites: usize = 4;

/// Consecutive relocated code-address sites. `start` is an RVA.
pub const Run = struct { start: u32, sites: u32 };

/// True when `va` lies inside the code range [code_va, code_va + code_len).
fn inCode(va: u32, code_va: u32, code_len: usize) bool {
    const lo: u64 = code_va;
    const v: u64 = va;
    return v >= lo and v - lo < @as(u64, code_len);
}

/// The dword stored at `rva`, read from the file bytes. Null when the word is not in
/// the file (no section, no file bytes, or past the end of the file).
pub fn wordAt(bytes: []const u8, sections: []const pe32.SectionInfo, rva: u32) ?u32 {
    const off = pe32.rvaToOffset(sections, rva) orelse return null;
    if (@as(u64, off) + 4 > bytes.len) return null;
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}

/// A HIGHLOW site inside the code section whose stored value is a code address.
fn isCodeSite(
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    image_base: u32,
    code_va: u32,
    code_len: usize,
    site: u32,
) bool {
    const code_rva: u64 = code_va -% image_base;
    const s: u64 = site;
    if (s < code_rva or s - code_rva >= @as(u64, code_len)) return false;
    const stored = wordAt(bytes, sections, site) orelse return false;
    return inCode(stored, code_va, code_len);
}

/// Runs of at least `min_run_sites` HIGHLOW sites inside the code section, each exactly
/// 4 bytes after the previous one, whose stored values are all code addresses. `sites`
/// is sorted (`relocs.highlowSites`). The result is sorted by start. The caller frees it.
pub fn findRuns(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    image_base: u32,
    sites: []const u32,
    code_va: u32,
    code_len: usize,
) ![]Run {
    var runs: std.ArrayList(Run) = .empty;
    errdefer runs.deinit(gpa);

    var i: usize = 0;
    while (i < sites.len) {
        if (!isCodeSite(bytes, sections, image_base, code_va, code_len, sites[i])) {
            i += 1;
            continue;
        }
        var count: u32 = 1;
        var j = i + 1;
        while (j < sites.len and
            @as(u64, sites[j]) == @as(u64, sites[j - 1]) + 4 and
            isCodeSite(bytes, sections, image_base, code_va, code_len, sites[j]))
        : (j += 1) count += 1;
        if (count >= min_run_sites) try runs.append(gpa, .{ .start = sites[i], .sites = count });
        i = j;
    }
    return runs.toOwnedSlice(gpa);
}

/// The result of reading one table.
pub const TableRead = struct {
    /// Entries read. Zero is a valid result (the first word is not a code address).
    entries: u32,
    /// True when the read stopped because the section (or the file) ended, not because
    /// a word was not a code address.
    ended_by_section_end: bool,
};

/// Reads the table at `start_va`: one dword per entry, stopping at the first dword that
/// is not a code address (D-06). There is no entry cap. The read is bounded by the
/// section that holds `start_va` and by the file bytes, so it never runs past either.
/// Any section with file bytes can hold a table. A start in no section, or in a section
/// without file bytes, reads zero entries.
pub fn readTable(
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    image_base: u32,
    code_va: u32,
    code_len: usize,
    start_va: u32,
) TableRead {
    const none: TableRead = .{ .entries = 0, .ended_by_section_end = true };
    const start_rva = start_va -% image_base;
    const idx = pe32.sectionForRva(sections, start_rva) orelse return none;
    const sec = sections[idx];
    if (!pe32.hasFileBytes(sec)) return none;
    const off: u64 = pe32.rvaToOffset(sections, start_rva) orelse return none;

    const delta: u64 = @as(u64, start_rva) - sec.virtual_address;
    const sec_left: u64 = @as(u64, pe32.effectiveSectionSize(sec)) - delta;
    const file_end: u64 = @min(@as(u64, sec.pointer_to_raw_data) + sec.size_of_raw_data, bytes.len);
    const file_left: u64 = file_end -| off;
    var left: u64 = @min(sec_left, file_left);
    var pos: u64 = off;
    var entries: u32 = 0;
    while (left >= 4) {
        const word = std.mem.readInt(u32, bytes[@intCast(pos)..][0..4], .little);
        if (!inCode(word, code_va, code_len)) return .{ .entries = entries, .ended_by_section_end = false };
        entries += 1;
        pos += 4;
        left -= 4;
    }
    return .{ .entries = entries, .ended_by_section_end = true };
}

/// The class of a relocated word inside `.text` that is not a table entry.
pub const PtrKind = enum {
    /// The stored value is a code address: a data_ptr start.
    code_start,
    /// The stored value is inside the image but outside `.text`.
    outside_text,
    /// The stored value is in no section.
    outside_any_section,
};

/// One relocated word in `.text`. `from` is the word's VA; `target` is the stored value.
pub const PtrCandidate = struct { target: u32, from: u32, kind: PtrKind };

pub const PtrPass = struct {
    /// Sorted by site (the order of `sites`). Every non-table relocated word that could be
    /// read is listed; none is dropped.
    candidates: []PtrCandidate,
    /// Sites in an executable section that could not be read: no file bytes, or the
    /// word runs past the end of the file.
    skipped: u32,

    pub fn deinit(self: PtrPass, gpa: std.mem.Allocator) void {
        gpa.free(self.candidates);
    }
};

fn inRun(runs: []const Run, site: u32) bool {
    for (runs) |r| {
        const s: u64 = site;
        if (s >= r.start and s < @as(u64, r.start) + 4 * @as(u64, r.sites)) return true;
    }
    return false;
}

/// True when the relocated dword at `off` is the disp32 of a memory operand with no base
/// register: `op [disp32]`, `op [reg*n+disp32]` (any prefix) or `mov eax, moffs`. `lea` is
/// not a memory access, so its address may still be a function.
pub fn isMemoryDisp(code: []const u8, off: usize) bool {
    if (off < 1) return false;
    const last = code[off - 1];
    if (last >= 0xa0 and last <= 0xa3) return true;
    if (last & 0x07 != 5) return false;
    if (off >= 2 and last & 0xc0 == 0 and hasModrm(code, off - 2)) return true;
    return off >= 3 and code[off - 2] & 0xc7 == 0x04 and hasModrm(code, off - 3);
}

/// True when the byte at `i` is an opcode that takes a ModRM memory operand.
fn hasModrm(code: []const u8, i: usize) bool {
    if (i >= 1 and code[i - 1] == 0x0f) return true;
    return switch (code[i]) {
        0x00...0x3f => code[i] & 7 < 4,
        0x69, 0x6b, 0x80...0x8b, 0x8f, 0xc0, 0xc1, 0xc6, 0xc7, 0xd0...0xd3, 0xd8...0xdf, 0xf6, 0xf7, 0xfe, 0xff => true,
        else => false,
    };
}

/// Classifies every HIGHLOW site in an executable section that is not a table entry
/// (a site inside a run). Sites in no section are left to the data pass in `discover`,
/// which counts them, so they are not counted here.
pub fn codeSitePointers(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    sections: []const pe32.SectionInfo,
    image_base: u32,
    sites: []const u32,
    runs: []const Run,
    code_va: u32,
    code_len: usize,
) !PtrPass {
    var list: std.ArrayList(PtrCandidate) = .empty;
    errdefer list.deinit(gpa);
    var skipped: u32 = 0;

    for (sites) |site| {
        const idx = pe32.sectionForRva(sections, site) orelse continue;
        if (!pe32.isExecutable(sections[idx].characteristics)) continue;
        if (inRun(runs, site)) continue;

        const off = pe32.rvaToOffset(sections, site) orelse {
            skipped += 1;
            continue;
        };
        if (@as(u64, off) + 4 > bytes.len) {
            skipped += 1;
            continue;
        }
        const stored = std.mem.readInt(u32, bytes[off..][0..4], .little);
        const from = image_base +% site;
        if (inCode(stored, code_va, code_len)) {
            try list.append(gpa, .{ .target = stored, .from = from, .kind = .code_start });
            continue;
        }
        const kind: PtrKind = if (pe32.sectionForRva(sections, stored -% image_base) != null)
            .outside_text
        else
            .outside_any_section;
        try list.append(gpa, .{ .target = stored, .from = from, .kind = kind });
    }
    return .{ .candidates = try list.toOwnedSlice(gpa), .skipped = skipped };
}

// ---- tests ----------------------------------------------------------------------------

const base: u32 = 0x00400000;

/// A PE image whose `.text` (RVA 0x1000, file 0x400) has HIGHLOW sites at `offs` on page
/// 0x1000. The words are left for the caller to write. The caller frees the image.
fn textSites(gpa: std.mem.Allocator, offs: []const u16) ![]u8 {
    const block_len: u32 = @intCast(8 + 2 * offs.len);
    const bytes = try relocs.relocImage(gpa, block_len, .{ .rva = 0x7000, .size = block_len });
    relocs.put32(bytes, 0x6400, 0x1000);
    relocs.put32(bytes, 0x6404, block_len);
    for (offs, 0..) |off, i| relocs.put16(bytes, 0x6408 + 2 * i, 0x3000 | off);
    return bytes;
}

test "findRuns (1): four consecutive relocated code-address words make one run" {
    const gpa = testing.allocator;
    const bytes = try textSites(gpa, &.{ 0x010, 0x014, 0x018, 0x01c });
    defer gpa.free(bytes);
    for ([_]usize{ 0x010, 0x014, 0x018, 0x01c }) |off| relocs.put32(bytes, 0x400 + off, base + 0x1040);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    const runs = try findRuns(gpa, bytes, layout.sections, layout.image_base, sites, base + 0x1000, 0x100);
    defer gpa.free(runs);

    try testing.expectEqual(@as(usize, 1), runs.len);
    try testing.expectEqual(@as(u32, 0x1010), runs[0].start);
    try testing.expectEqual(@as(u32, 4), runs[0].sites);
}

test "findRuns (2): three consecutive relocated code-address words make no run" {
    const gpa = testing.allocator;
    const bytes = try textSites(gpa, &.{ 0x010, 0x014, 0x018 });
    defer gpa.free(bytes);
    for ([_]usize{ 0x010, 0x014, 0x018 }) |off| relocs.put32(bytes, 0x400 + off, base + 0x1040);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    const runs = try findRuns(gpa, bytes, layout.sections, layout.image_base, sites, base + 0x1000, 0x100);
    defer gpa.free(runs);

    try testing.expectEqual(@as(usize, 0), runs.len);
}

test "readTable (3): four code addresses then a non-code word give entries 4 and no section end" {
    const gpa = testing.allocator;
    const bytes = try textSites(gpa, &.{});
    defer gpa.free(bytes);
    for ([_]usize{ 0x010, 0x014, 0x018, 0x01c }) |off| relocs.put32(bytes, 0x400 + off, base + 0x1040);
    relocs.put32(bytes, 0x420, 0x12345678);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const r = readTable(bytes, layout.sections, layout.image_base, base + 0x1000, 0x100, base + 0x1010);
    try testing.expectEqual(@as(u32, 4), r.entries);
    try testing.expect(!r.ended_by_section_end);
}

test "readTable (4): a table that runs to the end of its section stops there" {
    const gpa = testing.allocator;
    const bytes = try textSites(gpa, &.{});
    defer gpa.free(bytes);
    // .text is RVA 0x1000..0x5000, so the last four words end exactly at the section end.
    for ([_]usize{ 0x43f0, 0x43f4, 0x43f8, 0x43fc }) |off| relocs.put32(bytes, off, base + 0x1040);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const r = readTable(bytes, layout.sections, layout.image_base, base + 0x1000, 0x4000, base + 0x4ff0);
    try testing.expectEqual(@as(u32, 4), r.entries);
    try testing.expect(r.ended_by_section_end);
}

test "readTable (5): a first word that is not a code address gives entries 0" {
    const gpa = testing.allocator;
    const bytes = try textSites(gpa, &.{});
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x410, 0x12345678);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const r = readTable(bytes, layout.sections, layout.image_base, base + 0x1000, 0x100, base + 0x1010);
    try testing.expectEqual(@as(u32, 0), r.entries);
}

test "readTable (6): a table in a .data section of code addresses is read the same way" {
    const gpa = testing.allocator;
    const bytes = try textSites(gpa, &.{});
    defer gpa.free(bytes);
    // .data is RVA 0x5000 at file 0x4400.
    for ([_]usize{ 0x4410, 0x4414, 0x4418, 0x441c }) |off| relocs.put32(bytes, off, base + 0x1040);
    relocs.put32(bytes, 0x4420, 0x12345678);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const r = readTable(bytes, layout.sections, layout.image_base, base + 0x1000, 0x100, base + 0x5010);
    try testing.expectEqual(@as(u32, 4), r.entries);
}

test "codeSitePointers (7): code-section site classes, run entries left out, unreadable sites counted" {
    const gpa = testing.allocator;
    // Page 0x1000: 0x1020 stores code; 0x1030..0x103c are a run of table entries; 0x1080
    // stores a .data address; 0x1084 stores an address in no section. Page 0x4000: 0x4ffc
    // is the last word of .text, which the truncated call below cuts off.
    const dir_len: u32 = 24 + 12;
    const bytes = try relocs.relocImage(gpa, dir_len, .{ .rva = 0x7000, .size = dir_len });
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x6400, 0x1000);
    relocs.put32(bytes, 0x6404, 24);
    const page1 = [_]u16{ 0x3020, 0x3030, 0x3034, 0x3038, 0x303c, 0x3080, 0x3084, 0x0000 };
    for (page1, 0..) |e, i| relocs.put16(bytes, 0x6408 + 2 * i, e);
    relocs.put32(bytes, 0x6418, 0x4000);
    relocs.put32(bytes, 0x641c, 12);
    relocs.put16(bytes, 0x6420, 0x3ffc);
    relocs.put16(bytes, 0x6422, 0x0000);

    relocs.put32(bytes, 0x420, base + 0x1040);
    for ([_]usize{ 0x430, 0x434, 0x438, 0x43c }) |off| relocs.put32(bytes, off, base + 0x1040);
    relocs.put32(bytes, 0x480, base + 0x5100);
    relocs.put32(bytes, 0x484, base + 0x9000);

    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    try testing.expectEqual(@as(usize, 8), sites.len);
    const runs = try findRuns(gpa, bytes, layout.sections, layout.image_base, sites, base + 0x1000, 0x100);
    defer gpa.free(runs);
    try testing.expectEqual(@as(usize, 1), runs.len);
    try testing.expectEqual(@as(u32, 0x1030), runs[0].start);

    const pp = try codeSitePointers(gpa, bytes, layout.sections, layout.image_base, sites, runs, base + 0x1000, 0x100);
    defer pp.deinit(gpa);
    try testing.expectEqual(@as(u32, 0), pp.skipped);
    try testing.expectEqual(@as(usize, 4), pp.candidates.len);
    try testing.expectEqual(PtrKind.code_start, pp.candidates[0].kind);
    try testing.expectEqual(base + 0x1040, pp.candidates[0].target);
    try testing.expectEqual(base + 0x1020, pp.candidates[0].from);
    try testing.expectEqual(PtrKind.outside_text, pp.candidates[1].kind);
    try testing.expectEqual(base + 0x5100, pp.candidates[1].target);
    try testing.expectEqual(PtrKind.outside_any_section, pp.candidates[2].kind);
    try testing.expectEqual(base + 0x9000, pp.candidates[2].target);

    // Cut the file just after 0x43fe: the site at 0x4ffc needs four bytes to 0x4400.
    const cut = try codeSitePointers(gpa, bytes[0..0x43fe], layout.sections, layout.image_base, sites, runs, base + 0x1000, 0x100);
    defer cut.deinit(gpa);
    try testing.expectEqual(@as(u32, 1), cut.skipped);
    try testing.expectEqual(@as(usize, 3), cut.candidates.len);
}
