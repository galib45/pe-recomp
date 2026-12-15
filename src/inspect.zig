const std = @import("std");
const pe32 = @import("pe/pe32.zig");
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

    out.print("file={s}\nsize={d}\nmachine=0x{x}\nmagic=0x{x}\n", .{
        path, bytes.len, info.machine, info.magic,
    }) catch {};

    const folder = std.fs.path.dirname(path) orelse ".";
    const exe_name = std.fs.path.basename(path);
    _ = listFolder(io, gpa, out, folder, exe_name) catch |e| {
        err.print("inspect: {s}: cannot list folder ({s})\n", .{ folder, @errorName(e) }) catch {};
        return 1;
    };
    return 0;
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
