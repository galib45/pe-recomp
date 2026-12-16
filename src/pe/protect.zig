const std = @import("std");
const pe32 = @import("pe32.zig");
const testing = std.testing;

/// Protection check verdict.
pub const Verdict = struct {
    /// A strong refusal: section_name or entropy match. Only the first (table/section order) is kept.
    refusal: ?Finding = null,
    /// Weak byte-signature hints (never refuse).
    hints: []const Finding,
    /// Writable-and-executable section findings.
    wx_findings: []const WxFinding,
    /// Whether lifting is allowed for this file (false if any W+X section not in allow list).
    lift_allowed: bool = true,

    pub fn deinit(self: *Verdict, gpa: std.mem.Allocator) void {
        if (self.refusal) |r| {
            gpa.free(r.name);
            gpa.free(r.label);
        }
        for (self.hints) |h| {
            gpa.free(h.name);
            gpa.free(h.label);
        }
        for (self.wx_findings) |w| {
            gpa.free(w.section_name);
        }
        gpa.free(self.hints);
        gpa.free(self.wx_findings);
    }
};

/// A protection finding (refusal or hint).
pub const Finding = struct {
    kind: Kind,
    name: []const u8,
    label: []const u8,

    pub const Kind = enum {
        section_name,
        entropy,
        byte_hint,
    };
};

/// A writable-and-executable section finding.
pub const WxFinding = struct {
    section_name: []const u8,
    allowed: bool,
};

/// Result of checking a PE file for protection.
pub const CheckResult = struct {
    verdict: Verdict,
    /// BEGTEXT section entropy (whole-section), for reporting.
    begtext_entropy: ?f64 = null,
};

pub const CheckError = error{ OutOfMemory };

// ============================================================================
// Protection data tables (from pcrecomp analyze_sections.py)
// ============================================================================

/// Exact section-name matches (8-byte NUL-padded comparison).
/// Source: pcrecomp SUSPECT_SECTION_NAMES (13 entries)
const section_name_table = [_]struct {
    name: [8]u8,
    label: []const u8,
}{
    .{ .name = @as([8]u8, .{'.', 'b', 'i', 'n', 'd', 0, 0, 0}), .label = "SteamStub" },
    .{ .name = @as([8]u8, .{'s', 't', 'x', 't', '2', 0, 0, 0}), .label = "SafeDisc" },
    .{ .name = @as([8]u8, .{'s', 't', 'x', 't', '3', '7', '1', 0}), .label = "SafeDisc" },
    .{ .name = @as([8]u8, .{'.', 'c', 'm', 's', '_', 't', 0, 0}), .label = "SecuROM" },
    .{ .name = @as([8]u8, .{'.', 'c', 'm', 's', '_', 'd', 0, 0}), .label = "SecuROM" },
    .{ .name = @as([8]u8, .{'U', 'P', 'X', '0', 0, 0, 0, 0}), .label = "UPX" },
    .{ .name = @as([8]u8, .{'U', 'P', 'X', '1', 0, 0, 0, 0}), .label = "UPX" },
    .{ .name = @as([8]u8, .{'.', 'a', 's', 'p', 'a', 'c', 'k', 0}), .label = "ASPack" },
    .{ .name = @as([8]u8, .{'.', 'a', 'd', 'a', 't', 'a', 0, 0}), .label = "ASProtect" },
    .{ .name = @as([8]u8, .{'.', 'v', 'm', 'p', '0', 0, 0, 0}), .label = "VMProtect" },
    .{ .name = @as([8]u8, .{'.', 'v', 'm', 'p', '1', 0, 0, 0}), .label = "VMProtect" },
    .{ .name = @as([8]u8, .{'.', 't', 'h', 'e', 'm', 'i', 'd', 'a'}), .label = "Themida" },
    .{ .name = @as([8]u8, .{'.', 'p', 'e', 't', 'i', 't', 'e', 0}), .label = "Petite" },
};

/// Weak byte-signature hints (10 entries, whole-file search).
/// Source: pcrecomp PROTECTION_SIGS (filtered to 10 kept entries)
const byte_hint_table = [_]struct {
    sig: []const u8,
    label: []const u8,
}{
    .{ .sig = "SafeDisc", .label = "SafeDisc" },
    .{ .sig = "Macrovision", .label = "Macrovision" },
    .{ .sig = "secdrv", .label = "SafeDisc" },
    .{ .sig = "~df39", .label = "SafeDisc" },
    .{ .sig = "CLCD", .label = "SafeDisc" },
    .{ .sig = "dplayerx.dll", .label = "SafeDisc" },
    .{ .sig = "SecuROM", .label = "SecuROM" },
    .{ .sig = "CMS_t", .label = "SecuROM" },
    .{ .sig = "UPX!", .label = "UPX" },
    .{ .sig = "PECompact", .label = "PECompact" },
};

const ENTROPY_THRESHOLD: f64 = 7.2;
const EXEC_FLAG: u32 = 0x20000000; // IMAGE_SCN_MEM_EXECUTE
const WRITE_FLAG: u32 = 0x80000000; // IMAGE_SCN_MEM_WRITE

/// Check a PE file for protection signals.
/// `allow` is the list of section names from config [code] allow_writable_executable.
pub fn check(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    layout: pe32.Layout,
    allow: []const []const u8,
) CheckError!CheckResult {
    var hints: std.ArrayList(Finding) = .empty;
    var wx_findings: std.ArrayList(WxFinding) = .empty;
    errdefer hints.deinit(gpa);
    errdefer wx_findings.deinit(gpa);
    var verdict = Verdict{
        .hints = &.{},
        .wx_findings = &.{},
        .lift_allowed = true,
    };
    var begtext_entropy: ?f64 = null;

    // 1. Check exact section-name matches (refusal)
    for (layout.sections) |section| {
        // Pad section name to 8 bytes for comparison
        var padded_name: [8]u8 = @splat(0);
        const name_len = @min(section.name.len, 8);
        @memcpy(padded_name[0..name_len], section.name[0..name_len]);

        for (section_name_table) |entry| {
            if (std.mem.eql(u8, &padded_name, &entry.name)) {
                // Found a matching protector section name
                if (verdict.refusal == null) {
                    verdict.refusal = .{
                        .kind = Finding.Kind.section_name,
                        .name = try gpa.dupe(u8, section.name),
                        .label = try gpa.dupe(u8, entry.label),
                    };
                }
                // Keep checking other sections for W+X and hints, but only first refusal
            }
        }

        // 2. Check entropy on executable sections
        if (pe32.isExecutable(section.characteristics) and pe32.hasFileBytes(section)) {
            const section_bytes = bytes[section.pointer_to_raw_data ..][0..section.size_of_raw_data];
            const entropy = computeShannonEntropy(section_bytes);

            // Track BEGTEXT entropy for reporting
            if (std.mem.eql(u8, section.name, "BEGTEXT")) {
                begtext_entropy = entropy;
            }

            if (entropy >= ENTROPY_THRESHOLD and verdict.refusal == null) {
                verdict.refusal = .{
                    .kind = Finding.Kind.entropy,
                    .name = try gpa.dupe(u8, section.name),
                    .label = try gpa.dupe(u8, "high entropy"),
                };
            }
        }

        // 3. Check W+X sections
        if (pe32.isExecutable(section.characteristics) and pe32.isWritable(section.characteristics)) {
            var is_allowed = false;
            for (allow) |allowed_name| {
                if (std.mem.eql(u8, allowed_name, section.name)) {
                    is_allowed = true;
                    break;
                }
            }
            try wx_findings.append(gpa, .{
                .section_name = try gpa.dupe(u8, section.name),
                .allowed = is_allowed,
            });
            if (!is_allowed) {
                verdict.lift_allowed = false;
            }
        }
    }

    // 4. Check weak byte-signature hints (whole-file search, never refuse)
    for (byte_hint_table) |entry| {
        if (std.mem.indexOf(u8, bytes, entry.sig) != null) {
            try hints.append(gpa, .{
                .kind = Finding.Kind.byte_hint,
                .name = try gpa.dupe(u8, entry.sig),
                .label = try gpa.dupe(u8, entry.label),
            });
        }
    }

    verdict.hints = try hints.toOwnedSlice(gpa);
    verdict.wx_findings = try wx_findings.toOwnedSlice(gpa);

    return .{
        .verdict = verdict,
        .begtext_entropy = begtext_entropy,
    };
}

fn computeShannonEntropy(data: []const u8) f64 {
    if (data.len == 0) return 0.0;

    var freq: [256]usize = @splat(0);
    for (data) |b| {
        freq[b] += 1;
    }

    var entropy: f64 = 0.0;
    const n = @as(f64, @floatFromInt(data.len));
    for (freq) |f| {
        if (f != 0) {
            const p = @as(f64, @floatFromInt(f)) / n;
            entropy -= p * @log2(p);
        }
    }
    return entropy;
}

// ============================================================================
// Test data builders
// ============================================================================

/// Build a test PE with the given sections and a calculated file_len.
fn buildTestPe(
    gpa: std.mem.Allocator,
    sections: []const pe32.Section,
    dirs: []const pe32.DataDirectory,
    file_len: usize,
) ![]u8 {
    return pe32.build(gpa, .{
        .sections = sections,
        .dirs = dirs,
        .file_len = file_len,
    });
}

fn makeSection(
    name: []const u8,
    va: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
    virtual_size: u32,
) pe32.Section {
    return .{
        .name = name,
        .virtual_size = virtual_size,
        .virtual_address = va,
        .size_of_raw_data = raw_size,
        .pointer_to_raw_data = raw_ptr,
        .characteristics = characteristics,
    };
}

fn makeDirs(gpa: std.mem.Allocator) ![]pe32.DataDirectory {
    const dirs = try gpa.alloc(pe32.DataDirectory, 16);
    for (dirs) |*d| {
        d.* = pe32.DataDirectory{ .rva = 0, .size = 0 };
    }
    return dirs;
}

// ============================================================================
// Tests (RED phase - these should fail initially, now GREEN)
// ============================================================================

test "protect: UPX0 section produces refusal with label UPX kind section_name" {
    const gpa = testing.allocator;
    const sections = &.{
        makeSection("UPX0", 0x1000, 0x1000, 0x400, 0x60000020, 0),
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    const bytes = try buildTestPe(gpa, sections, dirs, 0x1400);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    if (result.verdict.refusal) |refusal| {
        try testing.expectEqualStrings("UPX", refusal.label);
        try testing.expect(refusal.kind == Finding.Kind.section_name);
        try testing.expectEqualStrings("UPX0", refusal.name);
    } else {
        try testing.expect(false); // Expected a refusal
    }
}

test "protect: .UPX0 or UPX0x does not match (no substring match)" {
    const gpa = testing.allocator;
    const sections = &.{
        makeSection(".UPX0", 0x1000, 0x1000, 0x400, 0x60000020, 0),
        makeSection("UPX0x", 0x2000, 0x1000, 0x1400, 0x60000020, 0),
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    const bytes = try buildTestPe(gpa, sections, dirs, 0x2400);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    try testing.expect(result.verdict.refusal == null);
}

test "protect: 64 KiB executable section with high entropy (>7.2) produces entropy refusal" {
    const gpa = testing.allocator;
    // Generate 64 KiB of pseudo-random data using xorshift
    const size: usize = 64 * 1024;
    var data = try gpa.alloc(u8, size);
    defer gpa.free(data);

    var state: u64 = 0x123456789abcdef0;
    for (0..size) |i| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const byte_val: u8 = @truncate(state);
        data[i] = byte_val;
    }

    const u32_size: u32 = @intCast(size);
    const sections = &.{
        makeSection(".text", 0x1000, u32_size, 0x400, 0x60000020, u32_size),
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    const file_len = 0x400 + size;
    const bytes = try buildTestPe(gpa, sections, dirs, file_len);
    // Overwrite the section data with our high-entropy data
    @memcpy(bytes[0x400 .. 0x400 + size], data);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    if (result.verdict.refusal) |refusal| {
        try testing.expect(refusal.kind == Finding.Kind.entropy);
        try testing.expectEqualStrings(".text", refusal.name);
    } else {
        try testing.expect(false); // Expected a refusal
    }
}

test "protect: same high-entropy bytes in non-executable section produces no refusal" {
    const gpa = testing.allocator;
    const size: usize = 64 * 1024;
    var data = try gpa.alloc(u8, size);
    defer gpa.free(data);

    var state: u64 = 0x123456789abcdef0;
    for (0..size) |i| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        const byte_val: u8 = @truncate(state);
        data[i] = byte_val;
    }

    const u32_size: u32 = @intCast(size);
    const sections = &.{
        makeSection(".data", 0x1000, u32_size, 0x400, 0xC0000040, u32_size), // not executable
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    const file_len = 0x400 + size;
    const bytes = try buildTestPe(gpa, sections, dirs, file_len);
    @memcpy(bytes[0x400 .. 0x400 + size], data);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    try testing.expect(result.verdict.refusal == null);
}

test "protect: UPX! bytes in file produces hint with kind byte_hint, no refusal" {
    const gpa = testing.allocator;
    const sections = &.{
        makeSection(".text", 0x1000, 0x1000, 0x400, 0x60000020, 0),
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    var bytes = try buildTestPe(gpa, sections, dirs, 0x1400);
    defer gpa.free(bytes);

    // Put UPX! signature somewhere in the file
    @memcpy(bytes[0x500 .. 0x504], "UPX!");

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    try testing.expect(result.verdict.refusal == null);
    try testing.expect(result.verdict.hints.len == 1);
    try testing.expectEqualStrings("UPX", result.verdict.hints[0].label);
    try testing.expect(result.verdict.hints[0].kind == Finding.Kind.byte_hint);
}

test "protect: executable section filled with 0x00 produces no refusal (entropy 0)" {
    const gpa = testing.allocator;
    const size: usize = 64 * 1024;
    const data = try gpa.alloc(u8, size);
    defer gpa.free(data);
    @memset(data, 0);

    const u32_size: u32 = @intCast(size);
    const sections = &.{
        makeSection(".text", 0x1000, u32_size, 0x400, 0x60000020, u32_size),
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    const file_len = 0x400 + size;
    const bytes = try buildTestPe(gpa, sections, dirs, file_len);
    @memcpy(bytes[0x400 .. 0x400 + size], data);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    try testing.expect(result.verdict.refusal == null);
}

test "protect: section with execute and write flags produces wx finding; lift_allowed false; allowed list makes it true" {
    const gpa = testing.allocator;
    const sections = &.{
        makeSection("BEGTEXT", 0x1000, 0x1000, 0x400, 0xE0000020, 0), // EXEC | WRITE | READ | CODE
    };
    const dirs = try makeDirs(gpa);
    defer gpa.free(dirs);
    const bytes = try buildTestPe(gpa, sections, dirs, 0x1400);
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = try pe32.identify(bytes, &diag);
    const layout = try pe32.readLayout(gpa, bytes, info);
    defer layout.deinit(gpa);

    // Without allow list
    var result1 = try check(gpa, bytes, layout, &.{});
    defer result1.verdict.deinit(gpa);
    try testing.expect(result1.verdict.wx_findings.len == 1);
    try testing.expectEqualStrings("BEGTEXT", result1.verdict.wx_findings[0].section_name);
    try testing.expect(!result1.verdict.wx_findings[0].allowed);
    try testing.expect(!result1.verdict.lift_allowed);

    // With allow list
    var result2 = try check(gpa, bytes, layout, &.{ "BEGTEXT" });
    defer result2.verdict.deinit(gpa);
    try testing.expect(result2.verdict.wx_findings.len == 1);
    try testing.expectEqualStrings("BEGTEXT", result2.verdict.wx_findings[0].section_name);
    try testing.expect(result2.verdict.wx_findings[0].allowed);
    try testing.expect(result2.verdict.lift_allowed);
    // Refusal set unchanged (still null)
    try testing.expect(result2.verdict.refusal == null);
}

test "protect: signature table has exactly 10 entries and excludes dropped signatures" {
    // Verify the byte_hint_table has exactly 10 entries
    try testing.expect(byte_hint_table.len == 10);

    // Verify excluded signatures are not present
    const excluded = [_][]const u8{
        "BoG_", "stxt", ".icd", "AddD",
        ".aspack", ".adata", ".petite", ".vmp0", ".themida",
    };
    for (excluded) |excl| {
        var found = false;
        for (byte_hint_table) |entry| {
            if (std.mem.eql(u8, entry.sig, excl)) {
                found = true;
                break;
            }
        }
        try testing.expect(!found);
    }
}

test "protect: thotd env-gated test produces no refusal and BEGTEXT entropy below 7.2" {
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

    var result = try check(gpa, bytes, layout, &.{});
    defer result.verdict.deinit(gpa);

    try testing.expect(result.verdict.refusal == null);
    // BEGTEXT entropy should be around 6.08 (from research)
    if (result.begtext_entropy) |ent| {
        try testing.expect(ent < 7.2);
        std.debug.print("BEGTEXT entropy: {d:.2}\n", .{ent});
    }
}
