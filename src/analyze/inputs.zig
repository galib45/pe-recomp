const std = @import("std");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");
const config = @import("../config/config.zig");
const discover = @import("discover.zig");

/// Why the analysis inputs cannot be built from a layout. Each case has one fixed message in
/// `analyze` and `lift`; the relocation errors pass through unchanged.
pub const Error = error{ EntryOutsideText, CodeNoFileBytes } || relocs.RelocError;

/// The config lists that feed discovery. Empty slices disable each clue source.
pub const Options = struct {
    entry_points: []const u32 = &.{},
    seeds: []const u32 = &.{},
    skip_ranges: []const config.Range = &.{},
};

/// The discovery inputs and the owned HIGHLOW site list they point into. Free with `deinit`
/// after the analysis that reads `inputs` has finished.
pub const Built = struct {
    inputs: discover.Inputs,
    sites: []u32,

    pub fn deinit(self: *Built, gpa: std.mem.Allocator) void {
        gpa.free(self.sites);
    }
};

/// Build `discover.Inputs` from a validated layout and the file bytes that match it. The code
/// section is the executable section that contains the entry point. The function does the same
/// work `analyze` always did, so `analyze` output does not change. `lift` calls it on the rebased
/// copy, so every VA it returns is in that copy's base (research Pitfall 8).
pub fn fromLayout(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout, opts: Options) Error!Built {
    // The code section is the executable section that contains the entry point.
    const idx = pe32.sectionForRva(layout.sections, layout.entry_rva) orelse return error.EntryOutsideText;
    const sec = layout.sections[idx];
    if (!pe32.isExecutable(sec.characteristics)) return error.EntryOutsideText;
    if (!pe32.hasFileBytes(sec)) return error.CodeNoFileBytes;

    // Code bytes: the section's file bytes, clamped to the virtual size, the raw size
    // and the file length. Bytes past the raw data are not in the file.
    const file_off: usize = sec.pointer_to_raw_data;
    const code_len = @min(
        @as(usize, pe32.effectiveSectionSize(sec)),
        @min(@as(usize, sec.size_of_raw_data), bytes.len -| file_off),
    );
    const code = bytes[file_off .. file_off + code_len];
    const code_va = layout.image_base +% sec.virtual_address;
    const entry_va = layout.image_base +% layout.entry_rva;

    // IAT range (data directory 12) for import-slot detection.
    // If directory 12 is not present, fall back to the .idata section range.
    const iat_dir = pe32.directory(layout.dirs, 12);
    var iat_va_start: u32 = 0;
    var iat_va_end: u32 = 0;
    if (iat_dir.rva != 0 and iat_dir.size != 0) {
        iat_va_start = layout.image_base +% iat_dir.rva;
        iat_va_end = layout.image_base +% iat_dir.rva + iat_dir.size;
    } else {
        // Fall back to .idata section if present
        for (layout.sections) |s| {
            if (std.mem.eql(u8, s.name, ".idata") and pe32.hasFileBytes(s)) {
                iat_va_start = layout.image_base +% s.virtual_address;
                iat_va_end = iat_va_start + pe32.effectiveSectionSize(s);
                break;
            }
        }
    }

    // Every HIGHLOW site, sorted. A malformed relocation block is a rejection, not a
    // silent skip: the relocation table is untrusted input.
    const sites = try relocs.highlowSites(gpa, bytes, layout);

    return .{
        .inputs = .{
            .code = code,
            .code_va = code_va,
            .image_base = layout.image_base,
            .entry_va = entry_va,
            .file = bytes,
            .sections = layout.sections,
            .highlow_sites = sites,
            .entry_points = opts.entry_points,
            .seeds = opts.seeds,
            .skip_ranges = opts.skip_ranges,
            .iat_va_start = iat_va_start,
            .iat_va_end = iat_va_end,
        },
        .sites = sites,
    };
}

test "fromLayout refuses an entry point outside every section" {
    // A layout whose entry RVA is in no section: the same message analyze prints.
    const gpa = testing.allocator;
    var secs = [_]pe32.SectionInfo{};
    var dirs = [_]pe32.DataDirectory{};
    const layout: pe32.Layout = .{
        .sections = &secs,
        .dirs = &dirs,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    };
    try testing.expectError(error.EntryOutsideText, fromLayout(gpa, &.{}, layout, .{}));
}
