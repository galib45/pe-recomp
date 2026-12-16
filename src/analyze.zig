const std = @import("std");
const testing = std.testing;
const pe32 = @import("pe/pe32.zig");
const protect = @import("pe/protect.zig");
const discover = @import("analyze/discover.zig");

/// `analyze <exe>`: find the functions reachable from the entry point in the
/// executable's code section and print them with the indirect-site and rejection
/// counts. Input is opened read-only; nothing is written to it.
/// Exit codes: 0 ok, 1 rejected or unreadable, 2 usage.
pub fn runWith(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    args: []const []const u8,
) u8 {
    // Usage errors are reported before any file is read.
    var path_opt: ?[]const u8 = null;
    for (args) |arg| {
        if (std.mem.startsWith(u8, arg, "-")) {
            err.print("analyze: unknown option '{s}'; usage: pe-recomp analyze <exe>\n", .{arg}) catch {};
            return 2;
        }
        if (path_opt != null) {
            err.print("analyze: too many arguments; usage: pe-recomp analyze <exe>\n", .{}) catch {};
            return 2;
        }
        path_opt = arg;
    }
    const path = path_opt orelse {
        err.print("analyze: missing path; usage: pe-recomp analyze <exe>\n", .{}) catch {};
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

    return analyzeBytes(gpa, path, bytes, out, err);
}

/// The analysis itself, on an image already in memory. `path` only labels messages.
fn analyzeBytes(
    gpa: std.mem.Allocator,
    path: []const u8,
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

    var analysis = discover.discover(gpa, code, code_va, entry_va) catch |e| {
        if (e == error.EntryOutsideCode) {
            err.print("analyze: {s}: rejected: entry point is past the file bytes of section {s}\n", .{ path, sec.name }) catch {};
            return 1;
        }
        err.print("analyze: {s}: discovery failed: {s}\n", .{ path, @errorName(e) }) catch {};
        return 1;
    };
    defer analysis.deinit(gpa);

    // Output contract (later plans extend it). Each line is checked for content, not
    // sequence; the sequence is owned by plan 03-06.
    for (analysis.functions) |f| {
        out.print("0x{x:0>8} size={d} clue={s}\n", .{ f.va, f.size(), discover.clueName(f.clue) }) catch {};
    }
    out.print("functions={d}\n", .{analysis.functions.len}) catch {};
    for (analysis.rejections) |r| {
        out.print("rejected 0x{x:0>8} from=0x{x:0>8} reason={s}\n", .{ r.va, r.from, r.reason }) catch {};
    }
    out.print("rejected={d}\n", .{analysis.rejections.len}) catch {};
    out.print("indirect_pending={d}\n", .{analysis.indirect_pending}) catch {};
    out.print("undecodable={d}\n", .{analysis.undecodable}) catch {};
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
