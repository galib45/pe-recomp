//! Whole-program output (Phase 6, plan 01): the files `lift --all` writes. Unit modules go under
//! `units/`, the dispatch table and entry VA are C (`recomp_dispatch.c`), the function declarations
//! are C (`recomp_funcs.h`), and `manifest.txt` describes them. The unit text comes from the
//! emitter in `lift.zig`; this file only lays the files out and formats the C and the manifest.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const ir = @import("ir.zig");
const callee = @import("callee.zig");
const manifest = @import("manifest.zig");
const rebase = @import("../pe/rebase.zig");
/// `runtime/pe_recomp_rt.c`, embedded at build time (build.zig). Every output folder gets this copy (plan 06-06).
const runtime = @import("pe_recomp_rt");
/// `runtime/pe_recomp_setjmp.c`, embedded the same way. Written only when the config has `[setjmp]`.
const runtime_setjmp = @import("pe_recomp_setjmp");

/// One trap of the whole-program output (plan 06-03): the function it is in, the trapped instruction's
/// VA, the fixed reason, and the index of the unit that holds it.
pub const Trap = struct {
    function_va: u32,
    va: u32,
    reason: []const u8,
    unit: u32,
};

/// One fallback function (plan 06-08b, D-18): a function whose body is not lifted. Its unit holds only
/// `declare void @sub_<VA8>()`, so the game supplies the body. `reason` is the first trap's reason in VA
/// order, or `config [fallback] functions` when the config named it. An `[output] extern_dispatch` VA whose
/// body could not be lifted is listed the same way: `fallback.txt` is every `sub_` the host must define.
pub const Fallback = struct {
    va: u32,
    reason: []const u8,
};

/// What `lift --all` writes. `vas` are the function starts, sorted ascending and unique (see
/// `sortedUnique`). The dispatch table and the funcs header are both written from this one list, so
/// they cannot disagree (threat T-06-01).
pub const Program = struct {
    /// Unit module texts, written as `units/unit_NNNN.ll` in order.
    units: []const []const u8,
    vas: []const u32,
    /// The rebased input's entry point (`recomp_entry_va`).
    entry_va: u32,
    /// The input file's bytes as read; the manifest digests them.
    input: []const u8,
    /// The rebased copy. Its bytes are written as `image.exe` when the delta is not zero.
    rebased: rebase.Rebased,
    /// Every trap in the units, written to `refusals.txt` and counted in the manifest.
    traps: []const Trap,
    /// `[output] extern_functions` names, declared `void NAME(void);` in recomp_funcs.h in this order.
    extern_names: []const []const u8 = &.{},
    /// `[wrap] functions` starts, sorted, in the emitted coordinates (plan 06-05). Each is called as
    /// `__wrap_sub_<VA8>` from the units that do not define it, and the dispatch table names it the same way.
    wrapped: []const u32 = &.{},
    /// The fallback functions (plan 06-08b). Their VAs stay in `vas` (so the dispatch table and the funcs
    /// header still name them), and their traps are not in `traps`. Written to `fallback.txt`.
    fallbacks: []const Fallback = &.{},
    /// `[output] extern_dispatch` VAs (generic), sorted ascending in the emitted coordinates. Each is a
    /// mid-function entry: dispatched as `sub_<VA8>` and declared in recomp_funcs.h, never a function start.
    /// The body is in the last unit, or the host's when `fallbacks` lists the VA.
    extern_dispatch: []const u32 = &.{},
    /// The config has `[setjmp]`: the units need pe_recomp_setjmp.c.
    setjmp: bool = false,
};

/// `fallback.txt` (plan 06-08b): one line per fallback function, `0x<VA8> <reason>`, sorted by VA. An empty
/// list writes no line. The VA is the function's entry, as the dispatch table names it.
pub fn writeFallback(gpa: std.mem.Allocator, w: *std.Io.Writer, fallbacks: []const Fallback) (std.Io.Writer.Error || std.mem.Allocator.Error)!void {
    const sorted = try gpa.dupe(Fallback, fallbacks);
    defer gpa.free(sorted);
    std.mem.sort(Fallback, sorted, {}, lessFallback);
    var va_buf: [8]u8 = undefined;
    for (sorted) |f| try w.print("0x{s} {s}\n", .{ ir.va8(&va_buf, f.va), f.reason });
}

fn lessFallback(_: void, a: Fallback, b: Fallback) bool {
    return a.va < b.va;
}

/// The first wrapped VA that is not a function start of `vas`, or null when every one is (plan 06-05).
/// Both lists are in the emitted coordinates.
pub fn firstUnknownWrap(vas: []const u32, wrapped: []const u32) ?u32 {
    for (wrapped) |va| {
        if (std.mem.indexOfScalar(u32, vas, va) == null) return va;
    }
    return null;
}

/// Functions per unit (plan 06-04): the old lifter's SPLIT (run_lift.py:91). Units follow ascending VA.
pub const functions_per_unit: usize = 400;

/// The unit's file name: `unit_NNNN.ll`, the same name `writeProgram` gives it.
pub fn unitName(buf: *[32]u8, index: u32) []const u8 {
    return std.fmt.bufPrint(buf, "unit_{d:0>4}.ll", .{index}) catch unreachable;
}

fn lessTrap(_: void, a: Trap, b: Trap) bool {
    if (a.va != b.va) return a.va < b.va;
    return a.unit < b.unit;
}

/// `refusals.txt`: one line per trap, `0x<VA8> <unit file name> <reason>`, sorted by trap VA and then
/// by unit. The VA is the trapped instruction's own VA. An empty list writes no line.
pub fn writeRefusals(gpa: std.mem.Allocator, w: *std.Io.Writer, traps: []const Trap) (std.Io.Writer.Error || std.mem.Allocator.Error)!void {
    const sorted = try gpa.dupe(Trap, traps);
    defer gpa.free(sorted);
    std.mem.sort(Trap, sorted, {}, lessTrap);
    var va_buf: [8]u8 = undefined;
    var unit_buf: [32]u8 = undefined;
    for (sorted) |t| {
        try w.print("0x{s} {s} {s}\n", .{ ir.va8(&va_buf, t.va), unitName(&unit_buf, t.unit), t.reason });
    }
}

/// The first VA of `extra` that is also a function start of `vas`, or null when none is (plan generic
/// `[output] extern_dispatch`). Both lists are in the emitted coordinates.
pub fn firstStartIn(vas: []const u32, extra: []const u32) ?u32 {
    for (extra) |va| {
        if (std.mem.indexOfScalar(u32, vas, va) != null) return va;
    }
    return null;
}

/// Sort ascending and drop repeats. Returns an owned slice; the caller frees it.
pub fn sortedUnique(gpa: std.mem.Allocator, vas: []const u32) std.mem.Allocator.Error![]u32 {
    const out = try gpa.dupe(u32, vas);
    errdefer gpa.free(out);
    std.mem.sort(u32, out, {}, std.sort.asc(u32));
    var n: usize = 0;
    for (out) |v| {
        if (n > 0 and out[n - 1] == v) continue;
        out[n] = v;
        n += 1;
    }
    return gpa.realloc(out, n);
}

/// `recomp_dispatch.c`: the table in ascending VA order, its count, and the entry VA. The entry type
/// and its fields come from recomp_types.h, so the compiler checks this file against that header.
/// The dispatch file defines no function, so every wrapped VA is named `__wrap_sub_` here (plan 06-05).
/// `extra` are the `[output] extern_dispatch` VAs (ascending, not starts of `vas`): they are merged into the
/// table in VA order, so the table stays sorted and its count includes them. Empty `extra` writes the same
/// bytes as before the option existed.
pub fn writeDispatchC(w: *std.Io.Writer, vas: []const u32, extra: []const u32, wrapped: []const u32, entry_va: u32) std.Io.Writer.Error!void {
    try w.writeAll("#include \"recomp_types.h\"\n#include \"recomp_funcs.h\"\n\n");
    try w.writeAll("const recomp_dispatch_entry_t recomp_dispatch_table[] = {\n");
    const names: callee.Namer = .{ .wrapped = wrapped };
    var buf: [32]u8 = undefined;
    var i: usize = 0;
    var j: usize = 0;
    while (i < vas.len or j < extra.len) {
        const take_start = j >= extra.len or (i < vas.len and vas[i] < extra[j]);
        const va = if (take_start) blk: {
            i += 1;
            break :blk vas[i - 1];
        } else blk: {
            j += 1;
            break :blk extra[j - 1];
        };
        try w.print("  {{ 0x{x:0>8}u, {s} }},\n", .{ va, names.symbol(&buf, va) });
    }
    try w.writeAll("};\n");
    try w.print("const uint32_t recomp_dispatch_count = {d};\n", .{vas.len + extra.len});
    try w.print("const uint32_t recomp_entry_va = 0x{x:0>8}u;\n", .{entry_va});
}

/// `recomp_funcs.h`: one `void sub_<VA8>(void);` per function, then one `void __wrap_sub_<VA8>(void);` per
/// wrapped start (plan 06-05), then the game's extern names in config order, then the entry VA. It does not
/// include recomp_types.h, so a unit or a host can include it alone. The names are already checked as C
/// identifiers by the config (threat T-06-08).
pub fn writeFuncsH(w: *std.Io.Writer, vas: []const u32, extra: []const u32, wrapped: []const u32, externs: []const []const u8) std.Io.Writer.Error!void {
    try w.writeAll("#pragma once\n#include <stdint.h>\n\n");
    var buf: [8]u8 = undefined;
    for (vas) |va| try w.print("void sub_{s}(void);\n", .{ir.va8(&buf, va)});
    // `[output] extern_dispatch` entries: lifted, or supplied by the game when fallback.txt lists them.
    for (extra) |va| try w.print("void sub_{s}(void);\n", .{ir.va8(&buf, va)});
    for (wrapped) |va| try w.print("void __wrap_sub_{s}(void);\n", .{ir.va8(&buf, va)});
    for (externs) |name| try w.print("void {s}(void);\n", .{name});
    try w.writeAll("\nextern const uint32_t recomp_entry_va;\n");
}

/// `manifest.txt`: fixed key order, no timestamps, no paths. The digest is over the input bytes as
/// read, before any rebase (the same rule as the single-function manifest).
pub fn writeManifest(w: *std.Io.Writer, p: Program) std.Io.Writer.Error!void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(p.input, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);

    var b_orig: [10]u8 = undefined;
    var b_linked: [10]u8 = undefined;
    var b_delta: [10]u8 = undefined;
    var b_entry: [10]u8 = undefined;
    var n_highlow: [16]u8 = undefined;
    var n_funcs: [16]u8 = undefined;
    var n_units: [16]u8 = undefined;
    var n_traps: [16]u8 = undefined;
    var n_fallback: [16]u8 = undefined;
    const highlow = std.fmt.bufPrint(&n_highlow, "{d}", .{p.rebased.highlow_applied}) catch unreachable;
    const funcs = std.fmt.bufPrint(&n_funcs, "{d}", .{p.vas.len}) catch unreachable;
    const units = std.fmt.bufPrint(&n_units, "{d}", .{p.units.len}) catch unreachable;
    const traps = std.fmt.bufPrint(&n_traps, "{d}", .{p.traps.len}) catch unreachable;
    const fallback = std.fmt.bufPrint(&n_fallback, "{d}", .{p.fallbacks.len}) catch unreachable;

    const fields = [_]manifest.Field{
        .{ .key = "manifest_version", .value = "1" },
        .{ .key = "tool", .value = "pe-recomp" },
        .{ .key = "zig", .value = builtin.zig_version_string },
        .{ .key = "input_sha256", .value = hex[0..] },
        .{ .key = "profile", .value = "recomp32" },
        .{ .key = "mode", .value = "whole" },
        .{ .key = "original_image_base", .value = manifest.hex32(&b_orig, p.rebased.original_base) },
        .{ .key = "linked_image_base", .value = manifest.hex32(&b_linked, p.rebased.linked_base) },
        .{ .key = "delta", .value = manifest.hex32(&b_delta, p.rebased.delta) },
        .{ .key = "highlow_applied", .value = highlow },
        .{ .key = "entry", .value = manifest.hex32(&b_entry, p.entry_va) },
        .{ .key = "functions", .value = funcs },
        .{ .key = "units", .value = units },
        .{ .key = "traps", .value = traps },
        .{ .key = "fallback", .value = fallback },
        .{ .key = "dispatch", .value = "recomp_dispatch.c" },
        .{ .key = "funcs", .value = "recomp_funcs.h" },
        .{ .key = "image_written", .value = if (p.rebased.delta != 0) "1" else "0" },
    };
    try manifest.write(w, &fields);
}

/// Write the whole-program tree into `out_dir`: `image.exe` when the base moved, `units/unit_NNNN.ll`,
/// `recomp_dispatch.c`, `recomp_funcs.h` and `manifest.txt`. Each file lands by a rename, so no reader
/// sees a partial file. One `wrote` line per file goes to `out`, named relative to `dir_name`.
/// Returns false after printing the reason to `err`.
pub fn writeProgram(
    io: std.Io,
    gpa: std.mem.Allocator,
    out_dir: std.Io.Dir,
    dir_name: []const u8,
    p: Program,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
) bool {
    if (p.rebased.delta != 0) {
        if (!writeAtomic(io, out_dir, "image.exe", p.rebased.bytes, err)) return false;
        out.print("lift: wrote {s}/image.exe\n", .{dir_name}) catch {};
    }

    out_dir.createDirPath(io, "units") catch |e| {
        err.print("lift: {s}/units: cannot create directory ({s})\n", .{ dir_name, @errorName(e) }) catch {};
        return false;
    };
    var units_dir = out_dir.openDir(io, "units", .{}) catch |e| {
        err.print("lift: {s}/units: cannot open directory ({s})\n", .{ dir_name, @errorName(e) }) catch {};
        return false;
    };
    defer units_dir.close(io);
    for (p.units, 0..) |text, i| {
        var name_buf: [32]u8 = undefined;
        const name = unitName(&name_buf, @intCast(i));
        if (!writeAtomic(io, units_dir, name, text, err)) return false;
        out.print("lift: wrote {s}/units/{s}\n", .{ dir_name, name }) catch {};
    }

    var refusals: std.Io.Writer.Allocating = .init(gpa);
    defer refusals.deinit();
    writeRefusals(gpa, &refusals.writer, p.traps) catch {
        err.print("lift: cannot build refusals.txt\n", .{}) catch {};
        return false;
    };
    if (!writeAtomic(io, out_dir, "refusals.txt", refusals.written(), err)) return false;
    out.print("lift: wrote {s}/refusals.txt ({d} traps)\n", .{ dir_name, p.traps.len }) catch {};

    var fb_txt: std.Io.Writer.Allocating = .init(gpa);
    defer fb_txt.deinit();
    writeFallback(gpa, &fb_txt.writer, p.fallbacks) catch {
        err.print("lift: cannot build fallback.txt\n", .{}) catch {};
        return false;
    };
    if (!writeAtomic(io, out_dir, "fallback.txt", fb_txt.written(), err)) return false;
    out.print("lift: wrote {s}/fallback.txt ({d} functions)\n", .{ dir_name, p.fallbacks.len }) catch {};

    var disp: std.Io.Writer.Allocating = .init(gpa);
    defer disp.deinit();
    writeDispatchC(&disp.writer, p.vas, p.extern_dispatch, p.wrapped, p.entry_va) catch {
        err.print("lift: cannot build recomp_dispatch.c\n", .{}) catch {};
        return false;
    };
    if (!writeAtomic(io, out_dir, "recomp_dispatch.c", disp.written(), err)) return false;
    out.print("lift: wrote {s}/recomp_dispatch.c\n", .{dir_name}) catch {};

    var funcs: std.Io.Writer.Allocating = .init(gpa);
    defer funcs.deinit();
    writeFuncsH(&funcs.writer, p.vas, p.extern_dispatch, p.wrapped, p.extern_names) catch {
        err.print("lift: cannot build recomp_funcs.h\n", .{}) catch {};
        return false;
    };
    if (!writeAtomic(io, out_dir, "recomp_funcs.h", funcs.written(), err)) return false;
    out.print("lift: wrote {s}/recomp_funcs.h\n", .{dir_name}) catch {};

    // The generic host reports (pe_recomp_unresolved, pe_recomp_trap), so the output builds without the
    // pe-recomp tree. The bytes are the embedded file's, the same on every run (research T-06-13).
    if (!writeAtomic(io, out_dir, "pe_recomp_rt.c", runtime.source, err)) return false;
    out.print("lift: wrote {s}/pe_recomp_rt.c\n", .{dir_name}) catch {};

    if (p.setjmp) {
        if (!writeAtomic(io, out_dir, "pe_recomp_setjmp.c", runtime_setjmp.source, err)) return false;
        out.print("lift: wrote {s}/pe_recomp_setjmp.c\n", .{dir_name}) catch {};
    }

    var man: std.Io.Writer.Allocating = .init(gpa);
    defer man.deinit();
    writeManifest(&man.writer, p) catch {
        err.print("lift: cannot build the manifest\n", .{}) catch {};
        return false;
    };
    if (!writeAtomic(io, out_dir, "manifest.txt", man.written(), err)) return false;
    out.print("lift: wrote {s}/manifest.txt\n", .{dir_name}) catch {};
    return true;
}

/// Write `data` to `dir/name` through a temporary name and a rename, so no reader sees a partial file.
/// Returns false after printing the reason to `err`.
pub fn writeAtomic(io: std.Io, dir: std.Io.Dir, name: []const u8, data: []const u8, err: *std.Io.Writer) bool {
    var tmp_buf: [64]u8 = undefined;
    const tmp_name = std.fmt.bufPrint(&tmp_buf, ".{s}.tmp", .{name}) catch return false;
    dir.writeFile(io, .{ .sub_path = tmp_name, .data = data }) catch |e| {
        err.print("lift: cannot write {s} ({s})\n", .{ tmp_name, @errorName(e) }) catch {};
        return false;
    };
    dir.rename(tmp_name, dir, name, io) catch |e| {
        dir.deleteFile(io, tmp_name) catch {};
        err.print("lift: cannot rename into place ({s})\n", .{@errorName(e)}) catch {};
        return false;
    };
    return true;
}

test "sortedUnique sorts ascending and drops repeats" {
    const gpa = testing.allocator;
    const got = try sortedUnique(gpa, &.{ 0x00401010, 0x00401000, 0x00401010, 0x00400FFF });
    defer gpa.free(got);
    try testing.expectEqualSlices(u32, &.{ 0x00400FFF, 0x00401000, 0x00401010 }, got);
}

test "dispatch C: sorted table, count, entry VA, and the header types" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeDispatchC(&out.writer, &.{ 0x00401000, 0x00401010 }, &.{}, &.{}, 0x00401010);
    const t = out.written();
    try testing.expect(std.mem.indexOf(u8, t, "#include \"recomp_types.h\"\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "  { 0x00401000u, sub_00401000 },\n  { 0x00401010u, sub_00401010 },\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "const uint32_t recomp_dispatch_count = 2;\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "const uint32_t recomp_entry_va = 0x00401010u;\n") != null);
}

test "funcs header: one declaration per VA, the entry extern, and no recomp_types.h include" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeFuncsH(&out.writer, &.{ 0x00401000, 0x00401010 }, &.{}, &.{}, &.{});
    const t = out.written();
    try testing.expect(std.mem.startsWith(u8, t, "#pragma once\n"));
    try testing.expect(std.mem.indexOf(u8, t, "void sub_00401000(void);\nvoid sub_00401010(void);\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "extern const uint32_t recomp_entry_va;\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "recomp_types.h") == null);
}

test "funcs header: extern names follow the function declarations, in config order" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeFuncsH(&out.writer, &.{0x00401000}, &.{}, &.{}, &.{ "thotd_watcom_longjmp", "second_fn" });
    try testing.expectEqualStrings(
        "#pragma once\n#include <stdint.h>\n\n" ++
            "void sub_00401000(void);\n" ++
            "void thotd_watcom_longjmp(void);\n" ++
            "void second_fn(void);\n" ++
            "\nextern const uint32_t recomp_entry_va;\n",
        out.written(),
    );
}

test "fallback.txt: one line per fallback, sorted by VA; an empty list writes nothing" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeFallback(gpa, &out.writer, &.{
        .{ .va = 0x00402000, .reason = "port I/O" },
        .{ .va = 0x00401000, .reason = "x87 (Phase 5)" },
    });
    try testing.expectEqualStrings("0x00401000 x87 (Phase 5)\n0x00402000 port I/O\n", out.written());

    var empty = std.Io.Writer.Allocating.init(gpa);
    defer empty.deinit();
    try writeFallback(gpa, &empty.writer, &.{});
    try testing.expectEqualStrings("", empty.written());
}

test "extern dispatch: a listed mid-function VA is merged into the table in VA order and counted" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeDispatchC(&out.writer, &.{ 0x00401000, 0x00401010 }, &.{ 0x00401005, 0x00401013 }, &.{}, 0x00401000);
    try testing.expectEqualStrings(
        "#include \"recomp_types.h\"\n#include \"recomp_funcs.h\"\n\n" ++
            "const recomp_dispatch_entry_t recomp_dispatch_table[] = {\n" ++
            "  { 0x00401000u, sub_00401000 },\n" ++
            "  { 0x00401005u, sub_00401005 },\n" ++
            "  { 0x00401010u, sub_00401010 },\n" ++
            "  { 0x00401013u, sub_00401013 },\n" ++
            "};\n" ++
            "const uint32_t recomp_dispatch_count = 4;\n" ++
            "const uint32_t recomp_entry_va = 0x00401000u;\n",
        out.written(),
    );
}

test "extern dispatch: the header declares a listed VA after the function starts, before the externs" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeFuncsH(&out.writer, &.{0x00401000}, &.{0x00401005}, &.{}, &.{"second_fn"});
    try testing.expectEqualStrings(
        "#pragma once\n#include <stdint.h>\n\n" ++
            "void sub_00401000(void);\n" ++
            "void sub_00401005(void);\n" ++
            "void second_fn(void);\n" ++
            "\nextern const uint32_t recomp_entry_va;\n",
        out.written(),
    );
}

test "firstStartIn: null when no extern VA is a start, else the first one that is" {
    const vas = [_]u32{ 0x00401000, 0x00401010 };
    try testing.expectEqual(@as(?u32, null), firstStartIn(&vas, &.{0x00401013}));
    try testing.expectEqual(@as(?u32, null), firstStartIn(&vas, &.{}));
    try testing.expectEqual(@as(?u32, 0x00401010), firstStartIn(&vas, &.{ 0x00401013, 0x00401010 }));
}

test "firstUnknownWrap: null when every wrapped VA is a start, else the first one that is not" {
    const vas = [_]u32{ 0x00401000, 0x00401010 };
    try testing.expectEqual(@as(?u32, null), firstUnknownWrap(&vas, &.{0x00401010}));
    try testing.expectEqual(@as(?u32, null), firstUnknownWrap(&vas, &.{}));
    try testing.expectEqual(@as(?u32, 0x00402000), firstUnknownWrap(&vas, &.{ 0x00401000, 0x00402000 }));
}
