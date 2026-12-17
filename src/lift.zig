const std = @import("std");
const testing = std.testing;
const pe32 = @import("pe/pe32.zig");
const protect = @import("pe/protect.zig");
const decode = @import("x86/decode.zig");
const ir = @import("lift/ir.zig");
const profile = @import("lift/profile_recomp32.zig");

/// Usage line shared by every refusal of `lift`.
pub const usage = "usage: pe-recomp lift <exe> --function <hexVA> [--base <hexVA>] [--config <file>] [--out <dir>]";

/// Default output directory (Phase 1 D-08). Gitignored; never a source path.
pub const default_out_dir = "src/recomp/gen";

const Options = struct {
    path: []const u8 = "",
    function_va: u32 = 0,
    out_dir: []const u8 = default_out_dir,
};

/// `lift <exe> --function <hexVA> [--out <dir>]`: lift one straight-line function to
/// `sub_<VA>.ll` in the recomp32 profile. This is the tracer form: a run of
/// `mov r32, imm32` instructions followed by `ret`. Anything else exits 1 with the VA
/// and mnemonic and writes nothing. Exit codes: 0 ok, 1 refused or unreadable, 2 usage,
/// 3 reserved option not implemented yet.
pub fn runWith(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    args: []const []const u8,
) u8 {
    var opts: Options = .{};
    if (parseArgs(err, args, &opts)) |code| return code;

    const st = std.Io.Dir.cwd().statFile(io, opts.path, .{}) catch |e| {
        err.print("lift: {s}: cannot read ({s})\n", .{ opts.path, @errorName(e) }) catch {};
        return 1;
    };
    if (st.kind == .directory) {
        err.print("lift: {s}: rejected: not a PE file: is a directory; pass the executable path\n", .{opts.path}) catch {};
        return 1;
    }
    const bytes = std.Io.Dir.cwd().readFileAlloc(io, opts.path, gpa, .unlimited) catch |e| {
        err.print("lift: {s}: cannot read ({s})\n", .{ opts.path, @errorName(e) }) catch {};
        return 1;
    };
    defer gpa.free(bytes);

    // Threat T-04-02: the output folder must not be the input file's folder or inside it.
    const inside = outInsideInputFolder(io, gpa, opts.path, opts.out_dir) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    if (inside) {
        err.print("lift: --out {s} is inside the input file's folder; refused\n", .{opts.out_dir}) catch {};
        return 1;
    }

    // Same identify, layout and protection gate as analyze, before anything is written.
    var diag: pe32.Diag = .{};
    const info = pe32.identify(bytes, &diag) catch |e| {
        var buf: [160]u8 = undefined;
        err.print("lift: {s}: rejected: {s}\n", .{ opts.path, pe32.reason(e, diag, &buf) }) catch {};
        return 1;
    };
    const layout = pe32.readLayout(gpa, bytes, info) catch |e| {
        err.print("lift: {s}: rejected: {s}\n", .{ opts.path, pe32.layoutReason(e) }) catch {};
        return 1;
    };
    defer layout.deinit(gpa);

    var protect_result = protect.check(gpa, bytes, layout, &.{}) catch |e| {
        err.print("lift: {s}: protection check failed: {s}\n", .{ opts.path, @errorName(e) }) catch {};
        return 1;
    };
    defer protect_result.verdict.deinit(gpa);
    if (protect_result.verdict.refusal) |refusal| {
        err.print("lift: {s}: refused: {s} ({s} {s})\n", .{
            opts.path,
            refusal.label,
            @tagName(refusal.kind),
            refusal.name,
        }) catch {};
        return 1;
    }
    if (!protect_result.verdict.lift_allowed) {
        err.print("lift: {s}: refused: writable and executable section is not in the config allow list\n", .{opts.path}) catch {};
        return 1;
    }

    // Emit the module in memory. Nothing reaches disk until the whole lift succeeds.
    const va = opts.function_va;
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    if (!emitModule(&w, bytes, layout, &.{va}, err)) return 1;

    // Atomic write: a temporary name, then a rename into place.
    var name_buf: [8]u8 = undefined;
    const va_text = ir.va8(&name_buf, va);
    var final_buf: [32]u8 = undefined;
    const final_name = std.fmt.bufPrint(&final_buf, "sub_{s}.ll", .{va_text}) catch unreachable;
    var tmp_buf: [48]u8 = undefined;
    const tmp_name = std.fmt.bufPrint(&tmp_buf, ".sub_{s}.ll.tmp", .{va_text}) catch unreachable;

    std.Io.Dir.cwd().createDirPath(io, opts.out_dir) catch |e| {
        err.print("lift: {s}: cannot create output directory ({s})\n", .{ opts.out_dir, @errorName(e) }) catch {};
        return 1;
    };
    var out_dir = std.Io.Dir.cwd().openDir(io, opts.out_dir, .{}) catch |e| {
        err.print("lift: {s}: cannot open output directory ({s})\n", .{ opts.out_dir, @errorName(e) }) catch {};
        return 1;
    };
    defer out_dir.close(io);

    out_dir.writeFile(io, .{ .sub_path = tmp_name, .data = w.text() }) catch |e| {
        err.print("lift: cannot write {s} ({s})\n", .{ tmp_name, @errorName(e) }) catch {};
        return 1;
    };
    out_dir.rename(tmp_name, out_dir, final_name, io) catch |e| {
        out_dir.deleteFile(io, tmp_name) catch {};
        err.print("lift: cannot rename into place ({s})\n", .{@errorName(e)}) catch {};
        return 1;
    };
    out.print("lift: wrote {s}/{s}\n", .{ opts.out_dir, final_name }) catch {};
    return 0;
}

/// Parse `lift` arguments. Returns an exit code when the run must stop, else null.
/// Path and options may come in any order; a missing path or `--function` is a usage error.
fn parseArgs(err: *std.Io.Writer, args: []const []const u8, opts: *Options) ?u8 {
    var path_opt: ?[]const u8 = null;
    var function_given = false;
    var out_given = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--function")) {
            if (function_given) return usageError(err, "--function given more than once");
            const value = takeValue(args, &i) orelse return usageError(err, "--function needs a hex address");
            opts.function_va = parseHexVa(value) orelse return usageError(err, "--function is not a 32-bit hex address");
            function_given = true;
        } else if (std.mem.eql(u8, arg, "--out")) {
            if (out_given) return usageError(err, "--out given more than once");
            opts.out_dir = takeValue(args, &i) orelse return usageError(err, "--out needs a directory");
            out_given = true;
        } else if (std.mem.eql(u8, arg, "--base") or std.mem.eql(u8, arg, "--config")) {
            err.print("lift: {s} is not implemented yet\n", .{arg}) catch {};
            return 3;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            err.print("lift: unknown option '{s}'; {s}\n", .{ arg, usage }) catch {};
            return 2;
        } else if (path_opt != null) {
            return usageError(err, "too many arguments");
        } else {
            path_opt = arg;
        }
    }
    opts.path = path_opt orelse return usageError(err, "missing executable path");
    if (!function_given) return usageError(err, "--function is required");
    return null;
}

fn usageError(err: *std.Io.Writer, msg: []const u8) u8 {
    err.print("lift: {s}; {s}\n", .{ msg, usage }) catch {};
    return 2;
}

fn takeValue(args: []const []const u8, i: *usize) ?[]const u8 {
    if (i.* + 1 >= args.len) return null;
    i.* += 1;
    return args[i.*];
}

/// Hex VA with an optional 0x prefix. Only hex digits are accepted (no separators).
fn parseHexVa(s: []const u8) ?u32 {
    const digits = if (s.len >= 2 and s[0] == '0' and (s[1] == 'x' or s[1] == 'X')) s[2..] else s;
    if (digits.len == 0 or digits.len > 8) return null;
    for (digits) |c| {
        if (!std.ascii.isHex(c)) return null;
    }
    return std.fmt.parseInt(u32, digits, 16) catch null;
}

/// True when `out` resolves to the input file's folder or to a path inside it.
fn outInsideInputFolder(io: std.Io, gpa: std.mem.Allocator, exe: []const u8, out: []const u8) !bool {
    const cwd = try std.process.currentPathAlloc(io, gpa);
    defer gpa.free(cwd);
    const exe_abs = try std.fs.path.resolveAlloc(gpa, &.{ cwd, exe });
    defer gpa.free(exe_abs);
    const out_abs = try std.fs.path.resolveAlloc(gpa, &.{ cwd, out });
    defer gpa.free(out_abs);
    const in_dir = std.fs.path.dirname(exe_abs) orelse return false;
    if (std.mem.eql(u8, out_abs, in_dir)) return true;
    return out_abs.len > in_dir.len and
        std.mem.startsWith(u8, out_abs, in_dir) and
        std.fs.path.isSep(out_abs[in_dir.len]);
}

const EmitError = std.Io.Writer.Error || error{Refused};

/// Emit one recomp32 module holding a `define` for each function VA in `vas`, after a
/// single prelude. Used by the CLI (one VA) and by the corpus runner (many). Returns false
/// after printing a refusal to `err`; the caller then discards `w`.
pub fn emitModule(
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    vas: []const u32,
    err: *std.Io.Writer,
) bool {
    emitModuleBody(w, bytes, layout, vas, err) catch |e| {
        if (e != error.Refused) err.print("lift: cannot build the module text ({s})\n", .{@errorName(e)}) catch {};
        return false;
    };
    return true;
}

fn emitModuleBody(
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    vas: []const u32,
    err: *std.Io.Writer,
) EmitError!void {
    try w.comment("pe-recomp lift, profile recomp32, tracer form");
    try profile.emitPrelude(w);
    for (vas) |va| {
        w.next_tmp = 0;
        const range = try codeRange(bytes, layout, va, err);
        try emitFunction(w, bytes, range.start, range.end, va, err);
    }
}

const CodeRange = struct { start: usize, end: usize };

/// File-offset range of the executable, file-backed section that holds `va`.
fn codeRange(bytes: []const u8, layout: pe32.Layout, va: u32, err: *std.Io.Writer) error{Refused}!CodeRange {
    if (va < layout.image_base) return refuseOutside(err, va);
    const rva = va - layout.image_base;
    const idx = pe32.sectionForRva(layout.sections, rva) orelse return refuseOutside(err, va);
    const sec = layout.sections[idx];
    if (!pe32.isExecutable(sec.characteristics) or !pe32.hasFileBytes(sec)) return refuseOutside(err, va);
    const start_u32 = pe32.rvaToOffset(layout.sections, rva) orelse return refuseOutside(err, va);
    const sec_end: u64 = @as(u64, sec.pointer_to_raw_data) + sec.size_of_raw_data;
    const bytes_end: u64 = bytes.len;
    const file_end: u64 = @min(sec_end, bytes_end);
    return .{ .start = @as(usize, start_u32), .end = @intCast(file_end) };
}

fn refuseOutside(err: *std.Io.Writer, va: u32) error{Refused} {
    err.print("lift: 0x{x:0>8}: outside executable file-backed code\n", .{va}) catch {};
    return error.Refused;
}

/// Decode the straight-line function at file range [start_off, file_end) and emit it.
fn emitFunction(
    w: *ir.Writer,
    bytes: []const u8,
    start_off: usize,
    file_end: usize,
    va: u32,
    err: *std.Io.Writer,
) EmitError!void {
    try w.line("; function 0x{X:0>8}", .{va});
    try profile.emitFunctionHeader(w, va);
    try profile.emitEntry(w, va);
    try profile.emitBlockLabel(w, va);

    var cur_va = va;
    var off: usize = start_off;
    while (true) {
        if (off >= file_end) {
            err.print("lift: 0x{x:0>8}: runs past the end of its section before a ret\n", .{cur_va}) catch {};
            return error.Refused;
        }
        const result = decode.decodeOne(bytes[off..file_end], cur_va);
        if (!result.ok) {
            err.print("lift: 0x{x:0>8}: undecodable, status 0x{x}\n", .{ cur_va, result.insn.status }) catch {};
            return error.Refused;
        }
        const insn = result.insn;
        const len: usize = insn.length;
        const opcode = bytes[off];
        const mnem = decode.mnemonic(&insn);

        if (len == 5 and opcode >= 0xB8 and opcode <= 0xBF and std.mem.eql(u8, mnem, "mov")) {
            const reg = profile.reg_names[opcode - 0xB8];
            const imm: u32 = std.mem.readInt(u32, bytes[off + 1 ..][0..4], .little);
            const signed: i32 = @bitCast(imm);
            try w.line("  ; 0x{X:0>8} mov {s}, imm32", .{ cur_va, reg });
            try w.line("  store i32 {d}, ptr %r_{s}, align 4", .{ signed, reg });
        } else if (len == 1 and opcode == 0xC3 and std.mem.eql(u8, mnem, "ret")) {
            // ret pops the return address: esp = esp + 4 (a plain add, no wrap flags).
            const t_old = w.tmp();
            const t_new = w.tmp();
            try w.line("  %t{d} = load i32, ptr %r_esp, align 4", .{t_old});
            try w.line("  %t{d} = add i32 %t{d}, 4", .{ t_new, t_old });
            try w.line("  store i32 %t{d}, ptr %r_esp, align 4", .{t_new});
            try profile.emitExit(w);
            try profile.emitFunctionFooter(w);
            return;
        } else {
            err.print("lift: 0x{x:0>8}: unsupported {s}\n", .{ cur_va, mnem }) catch {};
            return error.Refused;
        }
        cur_va += @intCast(len);
        off += len;
    }
}

/// True when any line starts with `target triple` or `target datalayout`.
fn hasTargetLine(text: []const u8) bool {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| {
        if (std.mem.startsWith(u8, l, "target triple") or std.mem.startsWith(u8, l, "target datalayout")) return true;
    }
    return false;
}

/// PE32 image with `code` at file offset 0x400 and `.text` at RVA 0x1000 (VA 0x00401000).
/// Test use only; the caller frees the result.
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

test "lift with no arguments exits 2 and names the command" {
    const io = testing.io;
    var out = std.Io.Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(testing.allocator);
    defer errw.deinit();
    const args = [_][]const u8{};
    try testing.expectEqual(@as(u8, 2), runWith(io, testing.allocator, &out.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "usage: pe-recomp lift") != null);
    try testing.expectEqual(@as(usize, 0), out.written().len);
}

test "lift tracer: mov imm32 then ret writes a deterministic sub_00401000.ll that zig cc accepts" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 78 56 34 12 = mov eax, 0x12345678; C3 = ret.
    const code = [_]u8{ 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "in", .default_dir);
    try tmp.dir.createDir(io, "out", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const out_dir = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_dir);
    const args = [_][]const u8{ exe, "--function", "0x00401000", "--out", out_dir };

    var out1 = std.Io.Writer.Allocating.init(gpa);
    defer out1.deinit();
    var err1 = std.Io.Writer.Allocating.init(gpa);
    defer err1.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out1.writer, &err1.writer, &args));
    try testing.expectEqual(@as(usize, 0), err1.written().len);

    const ll1 = try tmp.dir.readFileAlloc(io, "out/sub_00401000.ll", gpa, .unlimited);
    defer gpa.free(ll1);
    try testing.expect(std.mem.indexOf(u8, ll1, "define void @sub_00401000() {\n") != null);
    try testing.expect(std.mem.indexOf(u8, ll1, "  store i32 305419896, ptr %r_eax, align 4\n") != null);
    try testing.expect(std.mem.indexOf(u8, ll1, "  %t") != null and std.mem.indexOf(u8, ll1, "add i32") != null);
    try testing.expect(!hasTargetLine(ll1));

    // Same input again: byte-identical output.
    var out2 = std.Io.Writer.Allocating.init(gpa);
    defer out2.deinit();
    var err2 = std.Io.Writer.Allocating.init(gpa);
    defer err2.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out2.writer, &err2.writer, &args));
    const ll2 = try tmp.dir.readFileAlloc(io, "out/sub_00401000.ll", gpa, .unlimited);
    defer gpa.free(ll2);
    try testing.expectEqualSlices(u8, ll1, ll2);

    // The module compiles with zig cc, the only codegen compiler.
    const ll_path = try tmp.dir.realPathFileAlloc(io, "out/sub_00401000.ll", gpa);
    defer gpa.free(ll_path);
    const obj_path = try std.fs.path.join(gpa, &.{ out_dir, "sub_00401000.o" });
    defer gpa.free(obj_path);
    const cc_argv = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", ll_path, "-o", obj_path };
    const cc = try std.process.run(gpa, io, .{ .argv = &cc_argv });
    defer gpa.free(cc.stdout);
    defer gpa.free(cc.stderr);
    switch (cc.term) {
        .exited => |code_out| {
            if (code_out != 0) std.debug.print("zig cc failed:\n{s}", .{cc.stderr});
            try testing.expectEqual(@as(u8, 0), code_out);
        },
        else => return error.ZigCcDidNotExit,
    }
}

test "lift refuses an instruction outside the tracer shapes: names the VA and mnemonic, writes no file" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 00 00 00 = mov eax, 0; 90 = nop (refused); C3 = ret.
    const code = [_]u8{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0x90, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "in", .default_dir);
    try tmp.dir.createDir(io, "out", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const out_dir = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_dir);
    const args = [_][]const u8{ exe, "--function", "0x00401000", "--out", out_dir };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "lift: 0x00401005: unsupported nop\n") != null);
    try testing.expectEqual(@as(usize, 0), out_w.written().len);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_00401000.ll", .{})));
}

test "lift refuses an output folder that is the input file's folder" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(io, "in", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const in_dir = try tmp.dir.realPathFileAlloc(io, "in", gpa);
    defer gpa.free(in_dir);
    const args = [_][]const u8{ exe, "--function", "0x00401000", "--out", in_dir };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "inside the input file's folder") != null);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "in/sub_00401000.ll", .{})));
}
