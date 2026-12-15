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
    return 0;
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
