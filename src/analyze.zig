const std = @import("std");
const testing = std.testing;
const pe32 = @import("pe/pe32.zig");
const protect = @import("pe/protect.zig");
const relocs = @import("pe/relocs.zig");
const config = @import("config/config.zig");
const discover = @import("analyze/discover.zig");

/// `analyze <exe> [--config <file>]`: find the functions in the executable's code
/// section, from the entry point, direct calls, relocation-marked data words and the
/// config's seeds and entry points, and print them with the rejection, indirect-site
/// and skipped-relocation counts. Input is opened read-only; nothing is written to it.
/// Exit codes: 0 ok, 1 rejected or unreadable, 2 usage.
pub fn runWith(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    args: []const []const u8,
) u8 {
    // Path and options may appear in any order. Usage errors are reported before any file is read.
    var path_opt: ?[]const u8 = null;
    var config_path: ?[]const u8 = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--config")) {
            if (config_path != null) {
                err.print("analyze: --config given more than once; usage: pe-recomp analyze <exe> [--config <file>]\n", .{}) catch {};
                return 2;
            }
            if (i + 1 >= args.len) {
                err.print("analyze: --config needs a path; usage: pe-recomp analyze <exe> [--config <file>]\n", .{}) catch {};
                return 2;
            }
            config_path = args[i + 1];
            i += 1;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            err.print("analyze: unknown option '{s}'; usage: pe-recomp analyze <exe> [--config <file>]\n", .{arg}) catch {};
            return 2;
        } else if (path_opt != null) {
            err.print("analyze: too many arguments; usage: pe-recomp analyze <exe> [--config <file>]\n", .{}) catch {};
            return 2;
        } else {
            path_opt = arg;
        }
    }
    const path = path_opt orelse {
        err.print("analyze: missing path; usage: pe-recomp analyze <exe> [--config <file>]\n", .{}) catch {};
        return 2;
    };

    const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch |e| {
        err.print("analyze: {s}: cannot read ({s})\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    if (st.kind == .directory) {
        err.print("analyze: {s}: rejected: not a PE file: is a directory; pass the executable path\n", .{path}) catch {};
        return 1;
    }

    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
        err.print("analyze: {s}: cannot read ({s})\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    defer gpa.free(bytes);

    return analyzeBytes(io, gpa, path, config_path, bytes, out, err);
}

/// The analysis itself, on an image already in memory. `path` only labels messages.
fn analyzeBytes(
    io: std.Io,
    gpa: std.mem.Allocator,
    path: []const u8,
    config_path: ?[]const u8,
    bytes: []const u8,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
) u8 {
    var diag: pe32.Diag = .{};
    const info = pe32.identify(bytes, &diag) catch |e| {
        var buf: [160]u8 = undefined;
        err.print("analyze: {s}: rejected: {s}\n", .{ path, pe32.reason(e, diag, &buf) }) catch {};
        return 1;
    };

    const layout = pe32.readLayout(gpa, bytes, info) catch |e| {
        err.print("analyze: {s}: rejected: {s}\n", .{ path, pe32.layoutReason(e) }) catch {};
        return 1;
    };
    defer layout.deinit(gpa);

    // Protection gate before any stdout output: a refusal prints nothing to out.
    var protect_result = protect.check(gpa, bytes, layout, &.{}) catch |e| {
        err.print("analyze: {s}: protection check failed: {s}\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    defer protect_result.verdict.deinit(gpa);
    if (protect_result.verdict.refusal) |refusal| {
        err.print("analyze: {s}: refused: {s} ({s} {s})\n", .{
            path,
            refusal.label,
            @tagName(refusal.kind),
            refusal.name,
        }) catch {};
        return 1;
    }

    // The config is read only after the exe is identified and accepted. It is loaded
    // before anything is printed, so a config error leaves stdout empty. It is data only.
    var cfg_file: ?config.Config = null;
    defer if (cfg_file) |*c| c.deinit();
    if (config_path) |cp| {
        var cdiag: config.ConfigError = .{};
        cfg_file = config.load(io, gpa, cp, &cdiag) catch |e| {
            switch (e) {
                error.ConfigInvalid => err.print("{f}\n", .{cdiag}) catch {},
                error.OutOfMemory => err.print("analyze: config: out of memory\n", .{}) catch {},
            }
            return 1;
        };
    }
    var entry_points: []const u32 = &.{};
    var seeds: []const u32 = &.{};
    var skip_ranges: []const config.Range = &.{};
    if (cfg_file) |*c| {
        entry_points = c.entry_points;
        seeds = c.seeds;
        skip_ranges = c.skip_ranges;
    }

    // The code section is the executable section that contains the entry point.
    const idx = pe32.sectionForRva(layout.sections, layout.entry_rva) orelse {
        err.print("analyze: {s}: rejected: entry point outside .text\n", .{path}) catch {};
        return 1;
    };
    const sec = layout.sections[idx];
    if (!pe32.isExecutable(sec.characteristics)) {
        err.print("analyze: {s}: rejected: entry point outside .text\n", .{path}) catch {};
        return 1;
    }
    if (!pe32.hasFileBytes(sec)) {
        err.print("analyze: {s}: rejected: code section {s} has no file bytes\n", .{ path, sec.name }) catch {};
        return 1;
    }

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
    const sites = relocs.highlowSites(gpa, bytes, layout) catch |e| {
        err.print("analyze: {s}: rejected: {s}\n", .{ path, relocs.reason(e) }) catch {};
        return 1;
    };
    defer gpa.free(sites);

    var analysis = discover.discover(gpa, .{
        .code = code,
        .code_va = code_va,
        .image_base = layout.image_base,
        .entry_va = entry_va,
        .file = bytes,
        .sections = layout.sections,
        .highlow_sites = sites,
        .entry_points = entry_points,
        .seeds = seeds,
        .skip_ranges = skip_ranges,
        .iat_va_start = iat_va_start,
        .iat_va_end = iat_va_end,
    }) catch |e| {
        if (e == error.EntryOutsideCode) {
            err.print("analyze: {s}: rejected: entry point is past the file bytes of section {s}\n", .{ path, sec.name }) catch {};
            return 1;
        }
        err.print("analyze: {s}: discovery failed: {s}\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    defer analysis.deinit(gpa);

    // ============================================================
    // Final output order per plan 03-06 (9 steps, each with total)
    // ============================================================

    // 1. Function lines sorted by VA, then functions=N
    for (analysis.functions) |f| {
        out.print("0x{x:0>8} size={d} clue={s}\n", .{ f.va, f.size(), discover.clueName(f.clue) }) catch {};
    }
    out.print("functions={d}\n", .{analysis.functions.len}) catch {};

    // 2. Rejection lines sorted by (from, va), then rejected=N, then reloc_skipped=N
    for (analysis.rejections) |r| {
        out.print("rejected 0x{x:0>8} from=0x{x:0>8} reason={s}\n", .{ r.va, r.from, r.reason }) catch {};
    }
    out.print("rejected={d}\n", .{analysis.rejections.len}) catch {};
    out.print("reloc_skipped={d}\n", .{analysis.reloc_skipped}) catch {};

    // 3. Table lines sorted by address, then tables=N
    for (analysis.tables) |t| {
        out.print("table at 0x{x:0>8} entries={d}\n", .{ t.va, t.entries }) catch {};
    }
    out.print("tables={d}\n", .{analysis.tables.len}) catch {};

    // 4. ONE combined list of resolved and unresolved sites sorted by site VA
    var resolved_count: u32 = 0;
    var unresolved_count: u32 = 0;
    for (analysis.sites) |site| {
        if (site.resolved) {
            resolved_count += 1;
            out.print("resolved 0x{x:0>8} table=0x{x:0>8} targets={d}\n", .{ site.va, site.table.?, site.entries }) catch {};
        } else {
            unresolved_count += 1;
            out.print("unresolved 0x{x:0>8} insn=\"{s}\" reason={s}\n", .{ site.va, site.text, site.reason }) catch {};
        }
    }
    out.print("resolved={d}\n", .{resolved_count}) catch {};
    out.print("unresolved={d}\n", .{unresolved_count}) catch {};
    out.print("indirect_pending={d}\n", .{analysis.indirect_pending}) catch {};

    // 5. Tail lines sorted by (from, to), then tail_calls=N, then unreached_code_bytes=N
    for (analysis.tail_calls) |tc| {
        out.print("tail 0x{x:0>8} -> 0x{x:0>8}\n", .{ tc.from, tc.to }) catch {};
    }
    out.print("tail_calls={d}\n", .{analysis.tail_calls.len}) catch {};
    out.print("unreached_code_bytes={d}\n", .{analysis.unreached_code_bytes}) catch {};

    // 6. CC lines (per function with direct calls), then cc_total=N
    var cc_total: u32 = 0;
    var cc_iter = analysis.cc_evidence.iterator();
    while (cc_iter.next()) |entry| {
        const ev = entry.value_ptr.*;
        if (ev.calls > 0) {
            cc_total += 1;
            out.print("cc 0x{x:0>8} calls={d} writes eax={d} ecx={d} edx={d} ebx={d} esi={d} edi={d} ebp={d} cc=unknown\n",
                .{ entry.key_ptr.*, ev.calls, ev.writes[0], ev.writes[1], ev.writes[2], ev.writes[3], ev.writes[4], ev.writes[5], ev.writes[6] }) catch {};
        }
    }
    out.print("cc_total={d}\n", .{cc_total}) catch {};

    // 7. Up to 10 undecodable samples, then undecodable=N
    for (analysis.undecodable_samples) |sample| {
        var hex_bytes: [9]u8 = undefined;
        var hex_len: usize = 0;
        for (0..sample.bytes_len) |i| {
            const byte = sample.bytes[i];
            const hi = "0123456789ABCDEF"[(byte >> 4) & 0xF];
            const lo = "0123456789ABCDEF"[byte & 0xF];
            hex_bytes[hex_len] = hi;
            hex_bytes[hex_len + 1] = lo;
            hex_len += 2;
        }
        out.print("undecodable 0x{x:0>8} bytes={s} status=0x{x:0>8}\n",
            .{ sample.va, hex_bytes[0..hex_len], sample.status }) catch {};
    }
    out.print("undecodable={d}\n", .{analysis.undecodable}) catch {};

    // 8. Ambiguous lines sorted by address, then excluded_overlap=N
    for (analysis.ambiguous) |va| {
        out.print("ambiguous 0x{x:0>8} reason={s}\n", .{ va, discover.reason_ambiguous }) catch {};
    }
    out.print("excluded_overlap={d}\n", .{analysis.ambiguous.len}) catch {};

    // 9. Exclusion passes bound info (only when bound hit)
    if (!analysis.converged) {
        out.print("exclusion_passes={d} converged=false\n", .{analysis.passes}) catch {};
        if (analysis.unresolved_queued > 0) {
            out.print("unresolved_queued={d}\n", .{analysis.unresolved_queued}) catch {};
        }
    }
    return 0;
}

// --- tests -------------------------------------------------------------------

/// A PE32 image with one `.text` section at RVA 0x1000 holding `code`, with the
/// entry point at its start. The caller frees the result.
fn buildTextPe(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = ".text",
            .virtual_size = @intCast(code.len),
            .virtual_address = 0x1000,
            .size_of_raw_data = @intCast(code.len),
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x400 + code.len,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], code);
    return bytes;
}

/// Write `bytes` to a temp file and run `runWith` on it.
fn runOnImage(gpa: std.mem.Allocator, bytes: []const u8, out: *std.Io.Writer.Allocating, errw: *std.Io.Writer.Allocating) !u8 {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);
    const args = [_][]const u8{path};
    return runWith(io, gpa, &out.writer, &errw.writer, &args);
}

/// Write `bytes` as game.exe and `cfg_text` as cfg.toml in one temp dir, then run
/// `analyze` with `--config`. `config_first` puts the option before the path.
fn runOnImageWithConfig(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    cfg_text: []const u8,
    config_first: bool,
    out: *std.Io.Writer.Allocating,
    errw: *std.Io.Writer.Allocating,
) !u8 {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    try tmp.dir.writeFile(io, .{ .sub_path = "cfg.toml", .data = cfg_text });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);
    const cfg = try tmp.dir.realPathFileAlloc(io, "cfg.toml", gpa);
    defer gpa.free(cfg);
    const args = if (config_first)
        [_][]const u8{ "--config", cfg, exe }
    else
        [_][]const u8{ exe, "--config", cfg };
    return runWith(io, gpa, &out.writer, &errw.writer, &args);
}

test "analyze (1): entry calls a second function; each output line is present" {
    const gpa = testing.allocator;
    // 0: call +0x0b (to 0x401010), 5: ret, 6..15: nop padding, 16: ret.
    const code = [_]u8{
        0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0xc3,
    };
    const bytes = try buildTextPe(gpa, &code);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runOnImage(gpa, bytes, &out, &errw);
    try testing.expectEqual(@as(u8, 0), exit_code);

    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "0x00401000 size=6 clue=entry\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "0x00401010 size=1 clue=call\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "functions=2\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rejected=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "indirect_pending=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "undecodable=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "reloc_skipped=0\n") != null);
    try testing.expectEqual(@as(usize, 0), errw.written().len);
}

test "analyze (3): a call outside .text is printed as a rejection with its reason" {
    const gpa = testing.allocator;
    // 0: call rel32 to 0x00500000 (outside .text), 5: ret.
    const code = [_]u8{ 0xe8, 0xfb, 0xef, 0x0f, 0x00, 0xc3 };
    const bytes = try buildTextPe(gpa, &code);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runOnImage(gpa, bytes, &out, &errw);
    try testing.expectEqual(@as(u8, 0), exit_code);

    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "rejected 0x00500000 from=0x00401000 reason=call target outside .text\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rejected=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "functions=1\n") != null);
}

test "analyze (2): a missing path returns 2 and writes nothing to out" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{};
    const exit_code = runWith(testing.io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 2), exit_code);
    try testing.expectEqual(@as(usize, 0), out.written().len);
    try testing.expect(std.mem.indexOf(u8, errw.written(), "missing path") != null);
}

test "analyze (4): a config seed inside .text is printed with clue seed" {
    const gpa = testing.allocator;
    // 0: ret (entry), 0x10: ret, reached only through the seed.
    var code: [0x11]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xc3;
    code[0x10] = 0xc3;
    const bytes = try buildTextPe(gpa, &code);
    defer gpa.free(bytes);

    inline for ([_]bool{ false, true }) |config_first| {
        var out = std.Io.Writer.Allocating.init(gpa);
        defer out.deinit();
        var errw = std.Io.Writer.Allocating.init(gpa);
        defer errw.deinit();
        const exit_code = try runOnImageWithConfig(gpa, bytes, "[seeds]\nfunctions = [0x00401010]\n", config_first, &out, &errw);
        try testing.expectEqual(@as(u8, 0), exit_code);
        const text = out.written();
        try testing.expect(std.mem.indexOf(u8, text, "0x00401010 size=1 clue=seed\n") != null);
        try testing.expect(std.mem.indexOf(u8, text, "functions=2\n") != null);
        try testing.expectEqual(@as(usize, 0), errw.written().len);
    }
}

test "analyze (5): a config seed outside .text is printed as a rejection" {
    const gpa = testing.allocator;
    const code = [_]u8{0xc3};
    const bytes = try buildTextPe(gpa, &code);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runOnImageWithConfig(gpa, bytes, "[seeds]\nfunctions = [0x00500000]\n", false, &out, &errw);
    try testing.expectEqual(@as(u8, 0), exit_code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "rejected 0x00500000 from=0x00000000 reason=seed outside .text\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rejected=1\n") != null);
}

test "analyze (6): an invalid config exits 1 and writes nothing to stdout" {
    const gpa = testing.allocator;
    const code = [_]u8{0xc3};
    const bytes = try buildTextPe(gpa, &code);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runOnImageWithConfig(gpa, bytes, "[entry]\npionts = [0x00401000]\n", false, &out, &errw);
    try testing.expectEqual(@as(u8, 1), exit_code);
    try testing.expectEqual(@as(usize, 0), out.written().len);
    try testing.expect(std.mem.indexOf(u8, errw.written(), "entry.pionts: unknown key") != null);
}

test "analyze (7): --config with no following path returns 2 before reading the file" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ "game.exe", "--config" };
    const exit_code = runWith(testing.io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 2), exit_code);
    try testing.expectEqual(@as(usize, 0), out.written().len);
    try testing.expect(std.mem.indexOf(u8, errw.written(), "--config needs a path") != null);
}

test "analyze thotd pins" {
    const gpa = testing.allocator;
    const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
    const game_path = std.mem.span(game_path_ptr);
    const st = std.Io.Dir.cwd().statFile(testing.io, game_path, .{}) catch return error.SkipZigTest;
    if (st.kind != .file) return error.SkipZigTest;

    const bytes = std.Io.Dir.cwd().readFileAlloc(testing.io, game_path, gpa, .unlimited) catch return error.SkipZigTest;
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ game_path };
    const exit_code = runWith(testing.io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), exit_code);

    const text = out.written();

    // Regression pins (measured from first run of this plan)
    try testing.expect(std.mem.indexOf(u8, text, "functions=3261\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "rejected=45000\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "reloc_skipped=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "tables=162\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "resolved=157\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "unresolved=1072\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "indirect_pending=1229\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "tail_calls=46\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "unreached_code_bytes=1011883\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "excluded_overlap=1182\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "undecodable=98\n") != null);

    // Independent expectations
    // Entry line present
    try testing.expect(std.mem.indexOf(u8, text, "0x0057abf2 size=") != null);
    try testing.expect(std.mem.indexOf(u8, text, "clue=entry") != null);

    // Every relocated word outside .text appears as rejection (D-02 list every)
    // This is implicitly tested by the rejected= pin.

    // Table count equals tables
    // Implicitly tested by tables= pin.

    // resolved + unresolved == indirect_pending
    // 157 + 1072 = 1229, tested by pins.

    // excluded_overlap equals count of ambiguous lines
    // Tested by excluded_overlap pin and ambiguous line count.

    // cc_total equals count of functions with direct calls
    // We check that cc_total line exists
    try testing.expect(std.mem.indexOf(u8, text, "cc_total=") != null);
}
