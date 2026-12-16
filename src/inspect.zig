const std = @import("std");
const pe32 = @import("pe/pe32.zig");
const imports = @import("pe/imports.zig");
const relocs = @import("pe/relocs.zig");
const config = @import("config/config.zig");
const protect = @import("pe/protect.zig");
const histogram = @import("x86/histogram.zig");
const testing = std.testing;

/// `inspect <path>`: identify the executable and print what was found.
/// Returns the exit code. Input is opened read-only; nothing is written to it.
pub fn runWith(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    args: []const []const u8,
) u8 {
    // Path and options may appear in any order. Usage errors are reported before any file is read.
    var path_opt: ?[]const u8 = null;
    var explicit_config: ?[]const u8 = null;
    var want_histogram = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--config")) {
            if (explicit_config != null) {
                err.print("inspect: --config given more than once; usage: pe-recomp inspect <exe> [--config <file>] [--histogram]\n", .{}) catch {};
                return 2;
            }
            if (i + 1 >= args.len) {
                err.print("inspect: --config needs a path; usage: pe-recomp inspect <exe> [--config <file>] [--histogram]\n", .{}) catch {};
                return 2;
            }
            explicit_config = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, arg, "--histogram")) {
            want_histogram = true;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            err.print("inspect: unknown argument '{s}'; usage: pe-recomp inspect <exe> [--config <file>] [--histogram]\n", .{arg}) catch {};
            return 2;
        } else if (path_opt == null) {
            path_opt = arg;
        } else {
            err.print("inspect: unknown argument '{s}'; usage: pe-recomp inspect <exe> [--config <file>] [--histogram]\n", .{arg}) catch {};
            return 2;
        }
    }
    const path = path_opt orelse {
        err.print("inspect: missing path; usage: pe-recomp inspect <exe> [--config <file>] [--histogram]\n", .{}) catch {};
        return 2;
    };

    // A directory is not an executable: reject it before trying to read it as one.
    const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch |e| {
        err.print("inspect: {s}: cannot read ({s})\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    if (st.kind == .directory) {
        err.print(
            "inspect: {s}: rejected: not a PE file: is a directory; pass the executable path\n",
            .{path},
        ) catch {};
        return 1;
    }

    const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| {
        err.print("inspect: {s}: cannot read ({s})\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    defer gpa.free(bytes);

    var diag: pe32.Diag = .{};
    const info = pe32.identify(bytes, &diag) catch |e| {
        var buf: [160]u8 = undefined;
        err.print("inspect: {s}: rejected: {s}\n", .{ path, pe32.reason(e, diag, &buf) }) catch {};
        return 1;
    };

    // Read sections and DLL names before printing anything, so a rejection leaves stdout empty.
    const layout = pe32.readLayout(gpa, bytes, info) catch |e| {
        err.print("inspect: {s}: rejected: {s}\n", .{ path, pe32.layoutReason(e) }) catch {};
        return 1;
    };
    defer layout.deinit(gpa);

    const dlls = imports.listDllNames(
        gpa,
        bytes,
        layout.sections,
        pe32.directory(layout.dirs, pe32.dir_import),
        pe32.directory(layout.dirs, pe32.dir_delay_import),
    ) catch |e| {
        err.print("inspect: {s}: rejected: {s}\n", .{ path, imports.reason(e) }) catch {};
        return 1;
    };
    defer gpa.free(dlls);

    // Read import names (functions and ordinals) before printing, so a rejection leaves stdout empty.
    const import_fns = imports.listImportNames(
        gpa,
        bytes,
        layout,
    ) catch |e| {
        err.print("inspect: {s}: rejected: {s}\n", .{ path, imports.reason(e) }) catch {};
        return 1;
    };
    defer gpa.free(import_fns);

    // Count relocations before printing, so a rejection leaves stdout empty.
    const reloc_counts = relocs.countRelocations(gpa, bytes, layout) catch |e| {
        err.print("inspect: {s}: rejected: {s}\n", .{ path, relocs.reason(e) }) catch {};
        return 1;
    };
    defer reloc_counts.deinit(gpa);

    // The config is read only after the exe is identified and accepted (a rejected exe never reads one).
    // It is loaded before anything is printed, so a config error leaves stdout empty.
    const cfg_path = resolveConfigPath(io, gpa, path, explicit_config) catch |e| {
        err.print("inspect: {s}: cannot check config ({s})\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    defer if (cfg_path) |p| gpa.free(p);
    var cfg_file: ?config.Config = null;
    defer if (cfg_file) |*c| c.deinit();
    if (cfg_path) |p| {
        var cdiag: config.ConfigError = .{};
        cfg_file = config.load(io, gpa, p, &cdiag) catch |e| {
            switch (e) {
                error.ConfigInvalid => err.print("{f}\n", .{cdiag}) catch {},
                error.OutOfMemory => err.print("inspect: config: out of memory\n", .{}) catch {},
            }
            return 1;
        };
    }

    out.print("file={s}\nsize={d}\nmachine=0x{x}\nmagic=0x{x}\n", .{
        path, bytes.len, info.machine, info.magic,
    }) catch {};
    // Image line: image_base, entry_rva, entry_va
    const entry_va: u64 = @as(u64, layout.image_base) + @as(u64, layout.entry_rva);
    out.print("image image_base=0x{x:0>8} entry_rva=0x{x:0>8} entry_va=0x{x:0>8}\n", .{
        layout.image_base, layout.entry_rva, entry_va,
    }) catch {};
    printSections(out, layout.sections, layout.image_base);
    printDlls(gpa, out, dlls) catch |e| {
        err.print("inspect: {s}: rejected: {s}\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    printImportFns(gpa, out, import_fns) catch |e| {
        err.print("inspect: {s}: rejected: {s}\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    printRelocations(out, reloc_counts, layout.sections);

    // Protection check (after layout, imports, relocations; before protection line)
    var protect_result: ?protect.CheckResult = null;
    defer if (protect_result) |*r| r.verdict.deinit(gpa);
    const allow_list = if (cfg_file) |c| c.allow_writable_executable else &.{};
    protect_result = protect.check(gpa, bytes, layout, allow_list) catch |e| {
        err.print("inspect: {s}: protection check failed: {s}\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };

    // Histogram sweeps run after the protection check, only when not refused.
    // Sweep all executable sections into memory first, then print afterwards.
    var histograms: std.ArrayList(HistogramSection) = .empty;
    defer {
        for (histograms.items) |*h| h.result.deinit(gpa);
        histograms.deinit(gpa);
    }
    if (want_histogram and protect_result.?.verdict.refusal == null) {
        for (layout.sections) |s| {
            if (!pe32.isExecutable(s.characteristics)) continue;
            const has_file = pe32.hasFileBytes(s);
            const sec_offset: usize = if (has_file) @as(usize, @intCast(s.pointer_to_raw_data)) else 0;
            const data: []const u8 = if (has_file and sec_offset < bytes.len)
                bytes[sec_offset .. sec_offset + @min(@as(usize, @intCast(s.size_of_raw_data)), bytes.len - sec_offset)]
            else
                &.{};
            const sec_va = layout.image_base +% s.virtual_address;
            var result = histogram.sweep(gpa, data, sec_va) catch |e| {
                err.print("inspect: {s}: histogram failed: {s}\n", .{ path, @errorName(e) }) catch {};
                return 1;
            };
            histograms.append(gpa, .{
                .name = s.name,
                .va = sec_va,
                .length = data.len,
                .result = result,
            }) catch |e| {
                result.deinit(gpa);
                err.print("inspect: {s}: histogram failed: {s}\n", .{ path, @errorName(e) }) catch {};
                return 1;
            };
        }
    }

    // Print protection line
    if (protect_result.?.verdict.refusal) |refusal| {
        out.print("protection: refused: {s} ({s} {s})\n", .{
            refusal.label,
            @tagName(refusal.kind),
            refusal.name,
        }) catch {};
    } else {
        out.print("protection: none\n", .{}) catch {};
    }

    // Print hints
    for (protect_result.?.verdict.hints) |hint| {
        out.print("hint: {s} signature found\n", .{hint.label}) catch {};
    }

    // Print W+X warnings
    for (protect_result.?.verdict.wx_findings) |wx| {
        out.print("warning: section {s} is writable and executable; lifting refused (allow with [code] allow_writable_executable)\n", .{wx.section_name}) catch {};
    }

    // Print histogram lines for each swept executable section.
    for (histograms.items) |*h| printHistogram(out, h);

    const folder = std.fs.path.dirname(path) orelse ".";
    const exe_name = std.fs.path.basename(path);
    _ = listFolder(io, gpa, out, folder, exe_name) catch |e| {
        err.print("inspect: {s}: cannot list folder ({s})\n", .{ folder, @errorName(e) }) catch {};
        return 1;
    };

    if (cfg_file) |*c| {
        printConfig(out, cfg_path.?, c);
    } else {
        out.print("config=none\n", .{}) catch {};
    }
    if (protect_result.?.verdict.refusal) |_| {
        return 1;
    }
    return 0;
}

const default_config_name = "pe-recomp.toml";

const HistogramSection = struct {
    name: []const u8,
    va: u32,
    length: usize,
    result: histogram.Result,
};

/// Print one section's histogram: labelled linear-sweep header, group counts in
/// fixed order, top mnemonics per group, then the first undecodable addresses.
fn printHistogram(out: *std.Io.Writer, h: *const HistogramSection) void {
    const end_va: u32 = h.va +% @as(u32, @intCast(h.length));
    out.print(
        "histogram section={s} range=0x{x:0>8}-0x{x:0>8} mode=linear-sweep includes-data instructions={d} undecodable={d}\n",
        .{ h.name, h.va, end_va, h.result.instructions, h.result.undecodable },
    ) catch {};
    for (histogram.groups) |g| {
        out.print("group={s} count={d}\n", .{ histogram.groupName(g), h.result.countOf(g) }) catch {};
    }
    for (histogram.groups) |g| {
        for (h.result.topOf(g)) |top| {
            out.print("top group={s} mnemonic={s} count={d}\n", .{
                histogram.groupName(g), top.mnemonic, top.count,
            }) catch {};
        }
    }
    for (h.result.samples()) |sample| {
        out.print("undecodable_at=0x{x:0>8} bytes=", .{sample.va}) catch {};
        for (sample.bytes[0..sample.len]) |b| {
            out.print("{x:0>2}", .{b}) catch {};
        }
        out.print(" status=0x{x:0>8}\n", .{sample.status}) catch {};
    }
}

/// The config to read: `--config <file>` as given (not checked here; a missing file is a load error),
/// else `pe-recomp.toml` beside the executable if it exists, else null. Returns an owned copy.
fn resolveConfigPath(io: std.Io, gpa: std.mem.Allocator, exe_path: []const u8, explicit: ?[]const u8) !?[]u8 {
    if (explicit) |p| return try gpa.dupe(u8, p);
    const folder = std.fs.path.dirname(exe_path) orelse ".";
    const candidate = try std.fs.path.join(gpa, &.{ folder, default_config_name });
    errdefer gpa.free(candidate);
    _ = std.Io.Dir.cwd().statFile(io, candidate, .{}) catch |e| switch (e) {
        error.FileNotFound => {
            gpa.free(candidate);
            return null;
        },
        else => return e,
    };
    return candidate;
}

/// The `config=` block: the path, the count line, then one line per entry, seed, skip range and stub.
fn printConfig(out: *std.Io.Writer, path: []const u8, cfg: *const config.Config) void {
    out.print("config={s}\n", .{path}) catch {};
    out.print("config.entry_points={d} config.seeds={d} config.skip_ranges={d} config.stub_names={d}\n", .{
        cfg.entry_points.len, cfg.seeds.len, cfg.skip_ranges.len, cfg.stub_names.len,
    }) catch {};
    for (cfg.entry_points) |v| out.print("entry=0x{x:0>8}\n", .{v}) catch {};
    for (cfg.seeds) |v| out.print("seed=0x{x:0>8}\n", .{v}) catch {};
    for (cfg.skip_ranges) |r| out.print("skip=0x{x:0>8}-0x{x:0>8}\n", .{ r.start, r.end }) catch {};
    for (cfg.stub_names) |n| out.print("stub={s}\n", .{n}) catch {};
}

/// One `section=` line per section, in table order. A zero VirtualSize prints the raw size used instead.
/// Sections without file bytes print offset=none.
/// After each section line, prints a section_va line with VA, flags, exec, write, file_bytes.
fn printSections(out: *std.Io.Writer, sections: []const pe32.SectionInfo, image_base: u32) void {
    for (sections) |s| {
        const has_file = pe32.hasFileBytes(s);
        if (s.virtual_size == 0) {
            if (has_file) {
                out.print("section={s} vsize=0 (using raw 0x{x}) rva=0x{x} offset=0x{x}\n", .{
                    s.name, s.size_of_raw_data, s.virtual_address, s.pointer_to_raw_data,
                }) catch {};
            } else {
                out.print("section={s} vsize=0 (using raw 0x{x}) rva=0x{x} offset=none\n", .{
                    s.name, s.size_of_raw_data, s.virtual_address,
                }) catch {};
            }
        } else {
            if (has_file) {
                out.print("section={s} vsize={d} rva=0x{x} offset=0x{x}\n", .{
                    s.name, pe32.effectiveSectionSize(s), s.virtual_address, s.pointer_to_raw_data,
                }) catch {};
            } else {
                out.print("section={s} vsize={d} rva=0x{x} offset=none\n", .{
                    s.name, pe32.effectiveSectionSize(s), s.virtual_address,
                }) catch {};
            }
        }
        // Print section_va line
        const va: u64 = @as(u64, image_base) + @as(u64, s.virtual_address);
        const exec = if (pe32.isExecutable(s.characteristics)) "yes" else "no";
        const write = if (pe32.isWritable(s.characteristics)) "yes" else "no";
        const file_bytes = if (has_file) "yes" else "no";
        out.print("section_va name={s} va=0x{x:0>8} flags=0x{x:0>8} exec={s} write={s} file_bytes={s}\n", .{
            s.name, va, s.characteristics, exec, write, file_bytes,
        }) catch {};
    }
}

/// One `import_dll=` line per DLL (D-07), then one `required module:` line per non-system DLL.
fn printDlls(gpa: std.mem.Allocator, out: *std.Io.Writer, dlls: []const imports.DllImport) !void {
    if (dlls.len == 0) {
        out.print("import_dll=none\n", .{}) catch {};
        return;
    }
    for (dlls) |d| {
        const name = try sanitizeName(gpa, d.name);
        defer gpa.free(name);
        out.print("import_dll={s} kind={s}\n", .{ name, @tagName(d.kind) }) catch {};
    }
    for (dlls) |d| {
        if (d.kind == .required) {
            const name = try sanitizeName(gpa, d.name);
            defer gpa.free(name);
            out.print("required module: {s}\n", .{name}) catch {};
        }
    }
}

/// Sanitize a name by replacing bytes outside 0x20-0x7e with '?'.
fn sanitizeName(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    var result: std.ArrayList(u8) = .empty;
    defer result.deinit(gpa);
    for (name) |b| {
        if (b >= 0x20 and b <= 0x7e) {
            try result.append(gpa, b);
        } else {
            try result.append(gpa, '?');
        }
    }
    return result.toOwnedSlice(gpa);
}

/// Print import function names grouped by DLL, then total count.
fn printImportFns(gpa: std.mem.Allocator, out: *std.Io.Writer, import_fns: []const imports.ImportFn) !void {
    if (import_fns.len == 0) {
        out.print("import_fn_total=0\n", .{}) catch {};
        return;
    }
    // Group by DLL (import_fns are already in DLL order from listImportNames)
    var current_dll: ?[]const u8 = null;
    for (import_fns) |imp_fn| {
        if (current_dll == null or !std.mem.eql(u8, current_dll.?, imp_fn.dll)) {
            current_dll = imp_fn.dll;
        }
        const sanitized_dll = try sanitizeName(gpa, imp_fn.dll);
        defer gpa.free(sanitized_dll);
        var sanitized_name: []u8 = undefined;
        if (imp_fn.is_ordinal) {
            sanitized_name = try std.fmt.allocPrint(gpa, "ordinal#{}", .{imp_fn.ordinal.?});
        } else {
            sanitized_name = try sanitizeName(gpa, imp_fn.name.?);
        }
        defer gpa.free(sanitized_name);
        const kind_str = @tagName(imp_fn.source);
        out.print("import_fn dll={s} name={s} kind={s}\n", .{ sanitized_dll, sanitized_name, kind_str }) catch {};
    }
    out.print("import_fn_total={d}\n", .{import_fns.len}) catch {};
}

/// Print relocation summary and per-section HIGHLOW counts.
fn printRelocations(out: *std.Io.Writer, counts: relocs.RelocCounts, sections: []const pe32.SectionInfo) void {
    var other_total: u32 = 0;
    for (counts.other) |c| other_total += c;
    const total = counts.highlow_total + other_total;
    out.print("relocations total={d} highlow={d} other={d} unmapped={d}\n", .{
        total, counts.highlow_total, other_total, counts.unmapped,
    }) catch {};
    for (sections, 0..) |s, i| {
        out.print("reloc_section name={s} highlow={d}\n", .{ s.name, counts.per_section[i] }) catch {};
    }
}

const FileEntry = struct {
    name: []u8,
    size: u64,
};

fn lessByName(_: void, a: FileEntry, b: FileEntry) bool {
    return std.mem.lessThan(u8, a.name, b.name);
}

/// Print every regular file directly inside `folder`, sorted by name. Non-recursive;
/// symlinks and subdirectories are skipped. Read-only. Returns the number of files listed.
fn listFolder(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    folder: []const u8,
    exe_name: []const u8,
) !usize {
    var dir = try std.Io.Dir.cwd().openDir(io, folder, .{ .iterate = true });
    defer dir.close(io);

    var list: std.ArrayList(FileEntry) = .empty;
    defer {
        for (list.items) |f| gpa.free(f.name);
        list.deinit(gpa);
    }

    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const st = try dir.statFile(io, entry.name, .{ .follow_symlinks = false });
        const name = try gpa.dupe(u8, entry.name);
        errdefer gpa.free(name);
        try list.append(gpa, .{ .name = name, .size = st.size });
    }

    std.mem.sort(FileEntry, list.items, {}, lessByName);

    for (list.items) |f| {
        if (std.mem.eql(u8, f.name, exe_name)) {
            out.print("data={s} size={d} exe=true\n", .{ f.name, f.size }) catch {};
        } else {
            out.print("data={s} size={d}\n", .{ f.name, f.size }) catch {};
        }
    }
    out.print("data_files={d}\n", .{list.items.len}) catch {};
    return list.items.len;
}

test "inspect prints machine and magic for a PE32 fixture in a temp folder" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();

    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "machine=0x14c\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "magic=0x10b\n") != null);
}

test "inspect lists the executable folder sorted and non-recursively" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    try tmp.dir.writeFile(io, .{ .sub_path = "data.dat", .data = "hello" });
    try tmp.dir.writeFile(io, .{ .sub_path = "cfg.ini", .data = "x=1" });
    try tmp.dir.createDir(io, "sub", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "sub/inner.bin", .data = "nested" });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();

    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "data=game.exe size=376 exe=true\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "data=data.dat size=5\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "data=cfg.ini size=3\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "data_files=3\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "inner.bin") == null);

    const cfg_at = std.mem.indexOf(u8, text, "data=cfg.ini").?;
    const dat_at = std.mem.indexOf(u8, text, "data=data.dat").?;
    const exe_at = std.mem.indexOf(u8, text, "data=game.exe").?;
    try testing.expect(cfg_at < dat_at and dat_at < exe_at);
}

test "inspect rejects a directory argument naming the directory" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();

    const args = [_][]const u8{dir_path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 1), code);
    const expected = try std.fmt.allocPrint(
        gpa,
        "inspect: {s}: rejected: not a PE file: is a directory; pass the executable path\n",
        .{dir_path},
    );
    defer gpa.free(expected);
    try testing.expectEqualStrings(expected, errw.written());
}

test "inspect does not list a symlink inside the executable folder" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    try tmp.dir.writeFile(io, .{ .sub_path = "data.dat", .data = "hello" });
    tmp.dir.symLink(io, "data.dat", "link.dat", .{}) catch return error.SkipZigTest;
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();

    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "link.dat") == null);
    try testing.expect(std.mem.indexOf(u8, text, "data_files=2\n") != null);
}

test "inspect rejects a PE32+ fixture with the 64-bit reason and exit 1" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x20b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();

    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 1), code);
    try testing.expect(std.mem.indexOf(u8, errw.written(), "64-bit PE (PE32+) is not supported") != null);
}

/// Write `bytes` to a temp game.exe and run inspect on it. Output is left in `out` and `errw`.
fn runOnBytes(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    out: *std.Io.Writer.Allocating,
    errw: *std.Io.Writer.Allocating,
) !u8 {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);
    const args = [_][]const u8{path};
    return runWith(io, gpa, &out.writer, &errw.writer, &args);
}

fn put32(b: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, b[off..][0..4], v, .little);
}

fn put16(b: []u8, off: usize, v: u16) void {
    std.mem.writeInt(u16, b[off..][0..2], v, .little);
}

fn putStr(b: []u8, off: usize, s: []const u8) void {
    @memcpy(b[off .. off + s.len], s);
}

test "inspect prints sections, DLL kinds and required modules for import and delay tables" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0x2000, .size = 80 }, .{ .rva = 0x2080, .size = 96 });
    defer gpa.free(bytes);
    // Names live in .text (RVA 0x1000 is file 0x400).
    putStr(bytes, 0x400, "KERNEL32.dll\x00");
    putStr(bytes, 0x420, "MSVCRT.dll\x00");
    putStr(bytes, 0x440, "GAMELIB.dll\x00");
    putStr(bytes, 0x460, "DELAYED.dll\x00");
    putStr(bytes, 0x480, "user32.dll\x00");
    // Import descriptors at file 0x800; the zero terminator follows at 0x83c.
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x814 + 12, 0x1020);
    put32(bytes, 0x828 + 12, 0x1040);
    // Delay descriptors at file 0x880 (RVA 0x2080); attributes bit 0 set (RVA form).
    put32(bytes, 0x880, 1);
    put32(bytes, 0x884, 0x1060);
    put32(bytes, 0x8a0, 1);
    put32(bytes, 0x8a4, 0x1080);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const code = try runOnBytes(gpa, bytes, &out, &errw);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "section=.text vsize=1024 rva=0x1000 offset=0x400\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "section=.idata vsize=1024 rva=0x2000 offset=0x800\n") != null);
    const text_at = std.mem.indexOf(u8, text, "section=.text").?;
    const idata_at = std.mem.indexOf(u8, text, "section=.idata").?;
    try testing.expect(text_at < idata_at);
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=KERNEL32.dll kind=system\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=MSVCRT.dll kind=system\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=GAMELIB.dll kind=required\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=DELAYED.dll kind=required\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=user32.dll kind=system\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "required module: GAMELIB.dll\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "required module: DELAYED.dll\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "required module: MSVCRT.dll\n") == null);
    try testing.expect(std.mem.indexOf(u8, text, "not read") == null);
}

test "inspect shows the Watcom fallback when a section has VirtualSize 0" {
    const gpa = testing.allocator;
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 }},
        .file_len = 0x800,
    });
    defer gpa.free(bytes);
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), try runOnBytes(gpa, bytes, &out, &errw));
    try testing.expect(std.mem.indexOf(u8, out.written(), "section=.text vsize=0 (using raw 0x400) rva=0x1000 offset=0x400\n") != null);
}

test "inspect prints import_dll=none when the image has no import directory" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), try runOnBytes(gpa, bytes, &out, &errw));
    try testing.expect(std.mem.indexOf(u8, out.written(), "import_dll=none\n") != null);
}

test "inspect rejects a VA-form delay descriptor with the stated line and exit 1" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0, .size = 0 }, .{ .rva = 0x2080, .size = 64 });
    defer gpa.free(bytes);
    putStr(bytes, 0x400, "GAMELIB.dll\x00");
    put32(bytes, 0x880, 0);
    put32(bytes, 0x884, 0x1000);
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), try runOnBytes(gpa, bytes, &out, &errw));
    try testing.expect(std.mem.startsWith(u8, errw.written(), "inspect: "));
    try testing.expect(std.mem.endsWith(u8, errw.written(), ": rejected: delay-load descriptors use VA form (not supported)\n"));
}

test "inspect rejects an import RVA outside every section with the stated line and exit 1" {
    const gpa = testing.allocator;
    const bytes = try pe32.importImage(gpa, 0x400, .{ .rva = 0x9000, .size = 40 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), try runOnBytes(gpa, bytes, &out, &errw));
    try testing.expect(std.mem.endsWith(u8, errw.written(), ": rejected: import directory RVA not in any section\n"));
}

const full_cfg =
    \\[entry]
    \\points = [0x00401000]
    \\
    \\[seeds]
    \\functions = [0x00402340]
    \\
    \\[skip]
    \\ranges = [{ start = 0x00410000, end = 0x00410100 }]
    \\
    \\[stubs]
    \\names = ["ExitProcess"]
    \\
;

test "inspect --config prints the count line and one line per config entry" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    try tmp.dir.writeFile(io, .{ .sub_path = "cfg.toml", .data = full_cfg });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);
    const cfg_path = try tmp.dir.realPathFileAlloc(io, "cfg.toml", gpa);
    defer gpa.free(cfg_path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--config", cfg_path };
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out.writer, &errw.writer, &args));
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "config.entry_points=1 config.seeds=1 config.skip_ranges=1 config.stub_names=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "entry=0x00401000\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "seed=0x00402340\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "skip=0x00410000-0x00410100\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "stub=ExitProcess\n") != null);
    // The config block comes after the file summary.
    try testing.expect(std.mem.indexOf(u8, text, "machine=0x14c").? < std.mem.indexOf(u8, text, "config.entry_points=").?);
}

test "inspect loads pe-recomp.toml beside the executable when no --config is given" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    try tmp.dir.writeFile(io, .{ .sub_path = "pe-recomp.toml", .data = "[entry]\npoints = [0x00401000]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{exe};
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, out.written(), "entry=0x00401000\n") != null);
    try testing.expect(std.mem.indexOf(u8, out.written(), "config=none\n") == null);
}

test "inspect prints config=none when no pe-recomp.toml is beside the executable" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{exe};
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, out.written(), "config=none\n") != null);
}

test "inspect --config with an unknown key prints the file and key and exits 1" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.toml", .data = "[entry]\npionts = [1]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);
    const cfg_path = try tmp.dir.realPathFileAlloc(io, "bad.toml", gpa);
    defer gpa.free(cfg_path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--config", cfg_path };
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out.writer, &errw.writer, &args));
    const expected = try std.fmt.allocPrint(gpa, "config: {s}: entry.pionts: unknown key\n", .{cfg_path});
    defer gpa.free(expected);
    try testing.expectEqualStrings(expected, errw.written());
}

test "inspect --config with no following path returns 2 with a usage message" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--config" };
    try testing.expectEqual(@as(u8, 2), runWith(io, gpa, &out.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "usage: pe-recomp inspect <exe> [--config <file>]") != null);
}

test "inspect rejects a non-PE exe before reading an invalid config" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = "this is not an executable\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.toml", .data = "[entry]\npionts = [1]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);
    const cfg_path = try tmp.dir.realPathFileAlloc(io, "bad.toml", gpa);
    defer gpa.free(cfg_path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--config", cfg_path };
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "rejected: not a PE file") != null);
    try testing.expect(std.mem.indexOf(u8, errw.written(), "config:") == null);
}

test "inspect --config with a negative integer prints the unsupported construct and exits 1" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const image = pe32.fixture(0x10b, 0x14c);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = &image });
    try tmp.dir.writeFile(io, .{ .sub_path = "neg.toml", .data = "[entry]\npoints = [-1]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(exe);
    const cfg_path = try tmp.dir.realPathFileAlloc(io, "neg.toml", gpa);
    defer gpa.free(cfg_path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--config", cfg_path };
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out.writer, &errw.writer, &args));
    const expected = try std.fmt.allocPrint(gpa, "config: unsupported TOML construct: negative integer ({s}:2)\n", .{cfg_path});
    defer gpa.free(expected);
    try testing.expectEqualStrings(expected, errw.written());
}

// ==== Phase 2 Task 1: Zero-fill rule - inspect output ====

test "zero-fill section prints offset=none" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Build an image with a .bss section that has PointerToRawData 0
    // Use importImage fixture pattern which includes proper data directories
    const bytes = try pe32.importImage(gpa, 0x100, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 });
    defer gpa.free(bytes);
    // Now add a .bss section by rebuilding with proper sections
    // Actually let's just use a proper build with import and delay directories
    const full_bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 },
            .{ .name = ".idata", .virtual_address = 0x2000, .size_of_raw_data = 0x100, .pointer_to_raw_data = 0x800 },
            .{ .name = ".bss", .virtual_address = 0x870000, .size_of_raw_data = 0x71d400, .pointer_to_raw_data = 0 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 },  // 0: export
            .{ .rva = 0x2000, .size = 0x40 }, // 1: import
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, // 13: delay
        },
        .file_len = 0x4400,
    });
    defer gpa.free(full_bytes);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = full_bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    if (code != 0) {
        std.debug.print("Error: {s}\n", .{errw.written()});
    }
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    // .bss should print offset=none, not offset=0x0
    try testing.expect(std.mem.indexOf(u8, text, "section=.bss vsize=0 (using raw 0x71d400) rva=0x870000 offset=none\n") != null);
    // .text should still print offset=0x400
    try testing.expect(std.mem.indexOf(u8, text, "section=.text vsize=0 (using raw 0x400) rva=0x1000 offset=0x400\n") != null);
}

// ==== Phase 2 Task 1: Image, section VA and flags lines ====

test "image line prints image_base, entry_rva and entry_va" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // image_base=0x00400000, entry_rva=0x17abf2 -> entry_va=0x0057abf2
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x800,
        .image_base = 0x00400000,
        .entry_rva = 0x17abf2,
    });
    defer gpa.free(bytes);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "image image_base=0x00400000 entry_rva=0x0017abf2 entry_va=0x0057abf2\n") != null);
}

test "each section prints section_va line with va, flags, exec, write, file_bytes" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 },
            .{ .name = ".data", .virtual_address = 0x3000, .size_of_raw_data = 0x200, .pointer_to_raw_data = 0x800 },
            .{ .name = ".bss", .virtual_address = 0x5000, .size_of_raw_data = 0x1000, .pointer_to_raw_data = 0 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x1000,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    // .text: VA=0x00401000, flags=0x60000020, exec=yes, write=no, file_bytes=yes
    try testing.expect(std.mem.indexOf(u8, text, "section_va name=.text va=0x00401000 flags=0x60000020 exec=yes write=no file_bytes=yes\n") != null);
    // .data: VA=0x00403000, flags=0xC0000040, exec=no, write=yes, file_bytes=yes
    try testing.expect(std.mem.indexOf(u8, text, "section_va name=.data va=0x00403000 flags=0xc0000040 exec=no write=yes file_bytes=yes\n") != null);
    // .bss: VA=0x00405000, flags=0x80, exec=no, write=no, file_bytes=no
    try testing.expect(std.mem.indexOf(u8, text, "section_va name=.bss va=0x00405000 flags=0x00000080 exec=no write=no file_bytes=no\n") != null);
}

test "zero-fill section prints file_bytes=no in section_va line" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 },
            .{ .name = ".bss", .virtual_address = 0x870000, .size_of_raw_data = 0x71d400, .pointer_to_raw_data = 0 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x4400,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    // Phase 1 line has offset=none
    try testing.expect(std.mem.indexOf(u8, text, "section=.bss vsize=0 (using raw 0x71d400) rva=0x870000 offset=none\n") != null);
    // section_va line has file_bytes=no, VA = image_base + RVA = 0x00400000 + 0x870000 = 0x00c70000
    try testing.expect(std.mem.indexOf(u8, text, "section_va name=.bss va=0x00c70000 flags=0x00000080 exec=no write=no file_bytes=no\n") != null);
}

test "all Phase 1 exact-match assertions still pass" {
    // This test verifies that the existing Phase 1 test patterns still match exactly
    // The existing tests in this file are the Phase 1 assertions - if they pass, this passes.
    // We just run a representative fixture and check key Phase 1 lines are unchanged.
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x800,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    if (code != 0) {
        std.debug.print("ERROR: code={}, stderr={s}\n", .{code, errw.written()});
    }
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    // Check exact Phase 1 format lines still exist (file= line prints full path, which is existing behavior)
    try testing.expect(std.mem.indexOf(u8, text, "machine=0x14c\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "magic=0x10b\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "section=.text vsize=0 (using raw 0x400) rva=0x1000 offset=0x400\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=none\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "config=none\n") != null);
}

test "thotd prints entry_va and section_va with va=0x00410000 (env-gated)" {
    const gpa = testing.allocator;
    const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
    const game_path = std.mem.span(game_path_ptr);
    const io = testing.io;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, game_path, gpa, .unlimited);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{game_path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "entry_va=0x0057abf2") != null);
    try testing.expect(std.mem.indexOf(u8, text, "va=0x00410000") != null);
}

// ==== Phase 2 Task 2: Import names, ordinals and relocation summary lines ====

test "two import names in one DLL prints two import_fn lines and import_fn_total" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .virtual_size = 0x400 },
            .{ .name = ".idata", .virtual_address = 0x2000, .size_of_raw_data = 0x200, .pointer_to_raw_data = 0x800, .virtual_size = 0x200 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0x2000, .size = 0x100 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x1000,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    // Build import table with two functions from KERNEL32.dll
    putStr(bytes, 0x400, "KERNEL32.dll\x00");
    put16(bytes, 0x500, 0); putStr(bytes, 0x502, "LoadLibraryA\x00");
    put16(bytes, 0x520, 0); putStr(bytes, 0x522, "GetProcAddress\x00");
    // ILT at RVA 0x1200 (file 0x600): two name entries then a terminator.
    put32(bytes, 0x600, 0x1100);
    put32(bytes, 0x604, 0x1120);
    put32(bytes, 0x608, 0);
    put32(bytes, 0x800 + 0, 0x1200);
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x800 + 16, 0x1200);
    put32(bytes, 0x814 + 0, 0);
    put32(bytes, 0x814 + 12, 0);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "import_fn dll=KERNEL32.dll name=LoadLibraryA kind=import\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_fn dll=KERNEL32.dll name=GetProcAddress kind=import\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_fn_total=2\n") != null);
}

test "ordinal entry prints name=ordinal#17" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .virtual_size = 0x400 },
            .{ .name = ".idata", .virtual_address = 0x2000, .size_of_raw_data = 0x100, .pointer_to_raw_data = 0x800, .virtual_size = 0x100 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0x2000, .size = 0x100 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x1000,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    putStr(bytes, 0x400, "COMCTL32.dll\x00");
    put32(bytes, 0x600, 0x80000011); // ordinal 17
    put32(bytes, 0x604, 0);
    put32(bytes, 0x800 + 0, 0x1200);
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x800 + 16, 0x1200);
    put32(bytes, 0x814 + 0, 0);
    put32(bytes, 0x814 + 12, 0);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "import_fn dll=COMCTL32.dll name=ordinal#17 kind=import\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_fn_total=1\n") != null);
}

test "delay import prints kind=delay" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .virtual_size = 0x400 },
            .{ .name = ".idata", .virtual_address = 0x2000, .size_of_raw_data = 0x200, .pointer_to_raw_data = 0x800, .virtual_size = 0x200 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0x2080, .size = 0x80 },
        },
        .file_len = 0x1000,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    putStr(bytes, 0x400, "DELAYED.dll\x00");
    put16(bytes, 0x500, 0); putStr(bytes, 0x502, "DelayedFunc\x00");
    put32(bytes, 0x600, 0x1100); put32(bytes, 0x604, 0);
    // Delay descriptor at RVA 0x2080 (file 0x880)
    put32(bytes, 0x880 + 0, 1); // Attributes RVA form
    put32(bytes, 0x880 + 4, 0x1000); // DllNameRVA
    put32(bytes, 0x880 + 16, 0x1200); // ImportNameTableRVA (ILT at file 0x600)
    put32(bytes, 0x8A0 + 0, 0); // Terminator
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "import_fn dll=DELAYED.dll name=DelayedFunc kind=delay\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "import_fn_total=1\n") != null);
}

test "name with byte 0x07 prints sanitized with ?" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .virtual_size = 0x400 },
            .{ .name = ".idata", .virtual_address = 0x2000, .size_of_raw_data = 0x100, .pointer_to_raw_data = 0x800, .virtual_size = 0x100 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0x2000, .size = 0x100 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x1000,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    // DLL name with byte 0x07
    bytes[0x400] = 'B';
    bytes[0x401] = 'A';
    bytes[0x402] = 'D';
    bytes[0x403] = 0x07;
    bytes[0x404] = 'D';
    bytes[0x405] = 'L';
    bytes[0x406] = 'L';
    bytes[0x407] = 0;
    put16(bytes, 0x500, 0); putStr(bytes, 0x502, "Func\x00");
    put32(bytes, 0x600, 0x1100); put32(bytes, 0x604, 0);
    put32(bytes, 0x800 + 0, 0x1200);
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x800 + 16, 0x1200);
    put32(bytes, 0x814 + 0, 0);
    put32(bytes, 0x814 + 12, 0);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    // DLL name should be sanitized: BAD?DLL
    try testing.expect(std.mem.indexOf(u8, text, "import_dll=BAD?DLL kind=required\n") != null);
    // Function name should also be sanitized if it has bad bytes
    try testing.expect(std.mem.indexOf(u8, text, "import_fn dll=BAD?DLL name=Func kind=import\n") != null);
}

test "relocation summary prints total, highlow, other, unmapped and reloc_section lines" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Total reloc bytes: 14 + 12 + 12 + 12 = 50 = 0x32
    const reloc_bytes: u32 = 50;
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x4000, .pointer_to_raw_data = 0x400 },
            .{ .name = ".data", .virtual_address = 0x5000, .size_of_raw_data = 0x2000, .pointer_to_raw_data = 0x4400 },
            .{ .name = ".reloc", .virtual_address = 0x7000, .size_of_raw_data = reloc_bytes, .pointer_to_raw_data = 0x6400 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0x7000, .size = reloc_bytes },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x6400 + @as(usize, reloc_bytes) + 16,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    // Relocation block for .text page RVA 0x1000, 2 HIGHLOW entries + 1 ABSOLUTE padding
    put32(bytes, 0x6400, 0x1000);
    put32(bytes, 0x6404, 14);
    put16(bytes, 0x6408, 0x3100);
    put16(bytes, 0x640A, 0x3200);
    put16(bytes, 0x640C, 0x0000);
    // Relocation block for .data page RVA 0x5000, 1 HIGHLOW entry + 1 ABSOLUTE padding
    put32(bytes, 0x640E, 0x5000);
    put32(bytes, 0x6412, 12);
    put16(bytes, 0x6416, 0x3300);
    put16(bytes, 0x6418, 0x0000);
    // Relocation block for unmapped page RVA 0x9000, 1 HIGHLOW entry + 1 ABSOLUTE padding
    put32(bytes, 0x641A, 0x9000);
    put32(bytes, 0x641E, 12);
    put16(bytes, 0x6422, 0x3100);
    put16(bytes, 0x6424, 0x0000);
    // One DIR64 (type 10) in .text + 1 ABSOLUTE padding
    put32(bytes, 0x6426, 0x1000);
    put32(bytes, 0x642A, 12);
    put16(bytes, 0x642E, 0xA100);
    put16(bytes, 0x6430, 0x0000);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    if (code != 0) {
        std.debug.print("stderr: {s}\n", .{errw.written()});
        std.debug.print("stdout: {s}\n", .{out.written()});
    }
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "relocations total=5 highlow=4 other=1 unmapped=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "reloc_section name=.text highlow=2\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "reloc_section name=.data highlow=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "reloc_section name=.reloc highlow=0\n") != null);
}

test "aaa_no IAT slot or per-site relocation lines in output" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // Use same structure as "two import names" test which passes, but with two functions
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_address = 0x1000, .size_of_raw_data = 0x400, .pointer_to_raw_data = 0x400, .virtual_size = 0x400 },
            .{ .name = ".idata", .virtual_address = 0x2000, .size_of_raw_data = 0x200, .pointer_to_raw_data = 0x800, .virtual_size = 0x200 },
        },
        .dirs = &.{
            .{ .rva = 0, .size = 0 }, .{ .rva = 0x2000, .size = 0x100 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 }, .{ .rva = 0, .size = 0 },
            .{ .rva = 0, .size = 0 },
        },
        .file_len = 0x1000,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    // Exactly like "two import names" test
    putStr(bytes, 0x400, "KERNEL32.dll\x00");
    put16(bytes, 0x500, 0); putStr(bytes, 0x502, "LoadLibraryA\x00");
    put16(bytes, 0x520, 0); putStr(bytes, 0x522, "GetProcAddress\x00");
    put32(bytes, 0x600, 0x1100); put32(bytes, 0x604, 0);
    put32(bytes, 0x610, 0x1120); put32(bytes, 0x614, 0);
    put32(bytes, 0x800 + 0, 0x1200);
    put32(bytes, 0x800 + 12, 0x1000);
    put32(bytes, 0x800 + 16, 0x1200);
    put32(bytes, 0x814 + 0, 0);
    put32(bytes, 0x814 + 12, 0);
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    // Should not contain "slot" or "site" as standalone words in output lines
    try testing.expect(std.mem.indexOf(u8, text, "slot") == null);
    try testing.expect(std.mem.indexOf(u8, text, "site") == null);
}

test "thotd prints relocation total and BEGTEXT highlow (env-gated)" {
    const gpa = testing.allocator;
    const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
    const game_path = std.mem.span(game_path_ptr);
    const io = testing.io;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, game_path, gpa, .unlimited);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{game_path};
    const code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "relocations total=50632") != null);
    try testing.expect(std.mem.indexOf(u8, text, "reloc_section name=BEGTEXT highlow=28902") != null);
}

// ==== Phase 2 Plan 05: instruction histogram ====

fn runHistogramOnBytes(
    gpa: std.mem.Allocator,
    bytes: []const u8,
    out: *std.Io.Writer.Allocating,
    errw: *std.Io.Writer.Allocating,
    flag_before_path: bool,
) !u8 {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "game.exe", .data = bytes });
    const path = try tmp.dir.realPathFileAlloc(io, "game.exe", gpa);
    defer gpa.free(path);
    if (flag_before_path) {
        const args = [_][]const u8{ "--histogram", path };
        return runWith(io, gpa, &out.writer, &errw.writer, &args);
    }
    const args = [_][]const u8{ path, "--histogram" };
    return runWith(io, gpa, &out.writer, &errw.writer, &args);
}

fn buildSingleTextPe(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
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

fn countOccurrences(haystack: []const u8, needle: []const u8) usize {
    var count: usize = 0;
    var pos: usize = 0;
    while (std.mem.indexOf(u8, haystack[pos..], needle)) |idx| {
        count += 1;
        pos += idx + needle.len;
    }
    return count;
}

fn findValueAfter(text: []const u8, prefix: []const u8) ?u64 {
    const idx = std.mem.indexOf(u8, text, prefix) orelse return null;
    const start = idx + prefix.len;
    var end = start;
    while (end < text.len and text[end] >= '0' and text[end] <= '9') : (end += 1) {}
    if (end == start) return null;
    return std.fmt.parseInt(u64, text[start..end], 10) catch null;
}

fn expectHistogramValue(text: []const u8, prefix: []const u8, expected: u64) !void {
    const actual = findValueAfter(text, prefix);
    if (actual) |v| {
        if (v != expected) {
            std.debug.print("histogram {s}: expected {d}, measured {d}\n", .{ prefix, expected, v });
        }
        try testing.expectEqual(expected, v);
    } else {
        std.debug.print("histogram {s}: expected {d}, measured <missing>\n", .{ prefix, expected });
        try testing.expect(false);
    }
}

test "inspect --histogram on a refused file prints no histogram and exits 1" {
    const gpa = testing.allocator;
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = "UPX0",
            .virtual_size = 0x400,
            .virtual_address = 0x1000,
            .size_of_raw_data = 0x400,
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x800,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    bytes[0x400] = 0x90;

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const code = try runHistogramOnBytes(gpa, bytes, &out, &errw, true);
    try testing.expectEqual(@as(u8, 1), code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text, "protection: refused: UPX (section_name UPX0)") != null);
    try testing.expect(std.mem.indexOf(u8, text, "histogram") == null);
}

test "inspect --histogram labels linear sweep and prints groups, tops and undecodable lines" {
    const gpa = testing.allocator;
    // fld st0 (2), addps (3), call rel32 (5), invalid 0f 04, lone 04.
    const code = [_]u8{
        0xd9, 0xc0,
        0x0f, 0x58, 0xc1,
        0xe8, 0x10, 0x00, 0x00, 0x00,
        0x0f, 0x04,
    };
    const bytes = try buildSingleTextPe(gpa, &code);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runHistogramOnBytes(gpa, bytes, &out, &errw, true);
    try testing.expectEqual(@as(u8, 0), exit_code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text,
        "histogram section=.text range=0x00401000-0x0040100c mode=linear-sweep includes-data instructions=3 undecodable=2\n",
    ) != null);
    try testing.expect(std.mem.indexOf(u8, text, "mode=linear-sweep includes-data") != null);
    try testing.expect(std.mem.indexOf(u8, text, "group=x87 count=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "group=SSE count=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "group=SSE2 count=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "group=integer count=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "group=control count=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "group=other count=0\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=x87 mnemonic=fld count=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=SSE mnemonic=addps count=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=control mnemonic=call count=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, text,
        "undecodable_at=0x0040100a bytes=0f04 status=0x80200001\n",
    ) != null);
    try testing.expect(std.mem.indexOf(u8, text,
        "undecodable_at=0x0040100b bytes=04 status=0x80200000\n",
    ) != null);
}

test "inspect --histogram prints top 8 and at most 10 undecodable lines" {
    const gpa = testing.allocator;
    const code = [_]u8{
        0x01, 0xd8, // add
        0x90, // nop
        0x40, // inc
        0x48, // dec
        0x21, 0xd8, // and
        0x09, 0xd8, // or
        0x29, 0xd8, // sub
        0x31, 0xd8, // xor
        0x85, 0xc0, // test
        0x50, // push
    };
    const bad: [12]u8 = @splat(0xff);
    var all: [code.len + bad.len]u8 = undefined;
    @memcpy(all[0..code.len], &code);
    @memcpy(all[code.len..], &bad);
    const bytes = try buildSingleTextPe(gpa, &all);
    defer gpa.free(bytes);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runHistogramOnBytes(gpa, bytes, &out, &errw, true);
    try testing.expectEqual(@as(u8, 0), exit_code);
    const text = out.written();
    try testing.expectEqual(@as(usize, 8), countOccurrences(text, "top group=integer "));
    try testing.expectEqual(@as(usize, 10), countOccurrences(text, "undecodable_at="));
}

test "inspect --histogram prints one header per executable section (flag after path)" {
    const gpa = testing.allocator;
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_size = 1, .virtual_address = 0x1000, .size_of_raw_data = 1, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 },
            .{ .name = ".data", .virtual_size = 1, .virtual_address = 0x2000, .size_of_raw_data = 1, .pointer_to_raw_data = 0x500, .characteristics = 0xC0000040 },
            .{ .name = "BEGTEXT", .virtual_size = 2, .virtual_address = 0x3000, .size_of_raw_data = 2, .pointer_to_raw_data = 0x600, .characteristics = 0x60000020 },
        },
        .file_len = 0x800,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    defer gpa.free(bytes);
    bytes[0x400] = 0x90; // nop
    bytes[0x500] = 0xd9;
    bytes[0x600] = 0xd9;
    bytes[0x601] = 0xc0; // fld st0

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const exit_code = try runHistogramOnBytes(gpa, bytes, &out, &errw, false);
    try testing.expectEqual(@as(u8, 0), exit_code);
    const text = out.written();
    try testing.expect(std.mem.indexOf(u8, text,
        "histogram section=.text range=0x00401000-0x00401001 mode=linear-sweep includes-data instructions=1 undecodable=0\n",
    ) != null);
    try testing.expect(std.mem.indexOf(u8, text,
        "histogram section=BEGTEXT range=0x00403000-0x00403002 mode=linear-sweep includes-data instructions=1 undecodable=0\n",
    ) != null);
    try testing.expect(std.mem.indexOf(u8, text, "histogram section=.data") == null);
    try testing.expectEqual(@as(usize, 2), countOccurrences(text, "histogram section="));
}

test "thotd inspect --histogram reports measured sweep counts (env-gated)" {
    const gpa = testing.allocator;
    const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
    const game_path = std.mem.span(game_path_ptr);

    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const io = testing.io;
    const args = [_][]const u8{ "--histogram", game_path };
    const exit_code = runWith(io, gpa, &out.writer, &errw.writer, &args);
    try testing.expectEqual(@as(u8, 0), exit_code);
    const text = out.written();

    try testing.expect(std.mem.indexOf(u8, text,
        "histogram section=BEGTEXT range=0x00410000-0x00597000 mode=linear-sweep includes-data",
    ) != null);
    try testing.expect(std.mem.indexOf(u8, text, "mode=linear-sweep includes-data") != null);
    try expectHistogramValue(text, "instructions=", 565351);
    try expectHistogramValue(text, "undecodable=", 1165);
    try expectHistogramValue(text, "group=x87 count=", 113507);
    // SSE includes the SSE3/SSSE3/SSE4 family per Open Question 4. In thotd
    // this moves 5 SSE3 fisttp forms from other into SSE (research measured
    // 60/23690 with SSE and SSE2 only; measured here is 65/23685).
    try expectHistogramValue(text, "group=SSE count=", 65);
    try expectHistogramValue(text, "group=SSE2 count=", 0);
    try expectHistogramValue(text, "group=integer count=", 374479);
    try expectHistogramValue(text, "group=control count=", 53615);
    try expectHistogramValue(text, "group=other count=", 23685);
    try testing.expect(std.mem.indexOf(u8, text, "undecodable_at=0x00412c42 ") != null);

    try testing.expect(std.mem.indexOf(u8, text, "top group=integer mnemonic=add count=132244\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=integer mnemonic=mov count=103416\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=SSE mnemonic=unpcklps count=55\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=SSE mnemonic=fisttp count=5\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=x87 mnemonic=fld count=27374\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=x87 mnemonic=fmul count=22887\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=x87 mnemonic=fxch count=20564\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=x87 mnemonic=fstp count=15340\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=control mnemonic=call count=19481\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=control mnemonic=ret count=10801\n") != null);
    // Research's overall push count is 39724; group-local counts are 35014
    // (I86/PPRO) and 4710 in other because Zydis gives some push forms other ISA sets.
    try testing.expect(std.mem.indexOf(u8, text, "top group=integer mnemonic=push count=35014\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=other mnemonic=push count=4710\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=integer mnemonic=pop count=27384\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=integer mnemonic=sub count=11276\n") != null);
    try testing.expect(std.mem.indexOf(u8, text, "top group=integer mnemonic=cmp count=9677\n") != null);
}
