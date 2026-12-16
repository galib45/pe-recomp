const std = @import("std");
const pe32 = @import("pe/pe32.zig");
const imports = @import("pe/imports.zig");
const config = @import("config/config.zig");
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
    if (args.len == 0) {
        err.print("inspect: missing path; usage: pe-recomp inspect <exe> [--config <file>]\n", .{}) catch {};
        return 2;
    }
    const path = args[0];

    // Options come after the path. Usage errors are reported before any file is read.
    var explicit_config: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (!std.mem.eql(u8, args[i], "--config")) {
            err.print("inspect: unknown argument '{s}'; usage: pe-recomp inspect <exe> [--config <file>]\n", .{args[i]}) catch {};
            return 2;
        }
        if (explicit_config != null) {
            err.print("inspect: --config given more than once; usage: pe-recomp inspect <exe> [--config <file>]\n", .{}) catch {};
            return 2;
        }
        if (i + 1 >= args.len) {
            err.print("inspect: --config needs a path; usage: pe-recomp inspect <exe> [--config <file>]\n", .{}) catch {};
            return 2;
        }
        explicit_config = args[i + 1];
        i += 1;
    }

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
    printSections(out, layout.sections);
    printDlls(out, dlls);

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
    return 0;
}

const default_config_name = "pe-recomp.toml";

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
fn printSections(out: *std.Io.Writer, sections: []const pe32.SectionInfo) void {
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
    }
}

/// One `import_dll=` line per DLL (D-07), then one `required module:` line per non-system DLL.
fn printDlls(out: *std.Io.Writer, dlls: []const imports.DllImport) void {
    if (dlls.len == 0) {
        out.print("import_dll=none\n", .{}) catch {};
        return;
    }
    for (dlls) |d| {
        out.print("import_dll={s} kind={s}\n", .{ d.name, @tagName(d.kind) }) catch {};
    }
    for (dlls) |d| {
        if (d.kind == .required) out.print("required module: {s}\n", .{d.name}) catch {};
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
