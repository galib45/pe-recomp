const std = @import("std");
const pe32 = @import("pe/pe32.zig");
const imports = @import("pe/imports.zig");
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
        err.print("inspect: missing path; usage: pe-recomp inspect <exe>\n", .{}) catch {};
        return 2;
    }
    const path = args[0];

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
    return 0;
}

/// One `section=` line per section, in table order. A zero VirtualSize prints the raw size used instead.
fn printSections(out: *std.Io.Writer, sections: []const pe32.SectionInfo) void {
    for (sections) |s| {
        if (s.virtual_size == 0) {
            out.print("section={s} vsize=0 (using raw 0x{x}) rva=0x{x} offset=0x{x}\n", .{
                s.name, s.size_of_raw_data, s.virtual_address, s.pointer_to_raw_data,
            }) catch {};
        } else {
            out.print("section={s} vsize={d} rva=0x{x} offset=0x{x}\n", .{
                s.name, pe32.effectiveSectionSize(s), s.virtual_address, s.pointer_to_raw_data,
            }) catch {};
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
