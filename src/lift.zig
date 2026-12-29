const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const pe32 = @import("pe/pe32.zig");
const protect = @import("pe/protect.zig");
const rebase = @import("pe/rebase.zig");
const relocs = @import("pe/relocs.zig");
const config = @import("config/config.zig");
const ir = @import("lift/ir.zig");
const manifest = @import("lift/manifest.zig");
const profile = @import("lift/profile_recomp32.zig");
const alu = @import("lift/alu.zig");
const x87 = @import("lift/x87.zig");
const shifts = @import("lift/shift.zig");
const cfg_graph = @import("lift/cfg.zig");
const emit = @import("lift/emit.zig");
const refuse = @import("lift/refuse.zig");
const whole = @import("lift/whole.zig");
const setjmp = @import("lift/setjmp.zig");
const inputs = @import("analyze/inputs.zig");
const discover = @import("analyze/discover.zig");

/// Usage line shared by every refusal of `lift`.
/// `--trace-enter` (with `--all` only) needs the game's trace build (RECOMP_TRACE, calltrace.c) to link.
pub const usage = "usage: pe-recomp lift <exe> (--function <hexVA> | --all) [--base <hexVA>] [--config <file>] [--out <dir>] [--trace-enter]";

/// Same-directory helper for the single-function path; the whole-program path uses it too.
const writeAtomic = whole.writeAtomic;

/// Default output directory (Phase 1 D-08). Gitignored; never a source path.
pub const default_out_dir = "src/recomp/gen";

/// Default image base (RT-01, OD-1). `--base` and config `[image] base` override it.
pub const default_base: u32 = 0x10000000;

const Options = struct {
    path: []const u8 = "",
    function_va: u32 = 0,
    /// `--all`: every function start analyze finds, written as a whole program (plan 01).
    all: bool = false,
    out_dir: []const u8 = default_out_dir,
    base: ?u32 = null,
    config_path: ?[]const u8 = null,
    /// `--trace-enter` (plan 06-06): a `recomp_trace_enter` call at each function entry. Needs `--all`.
    trace_enter: bool = false,
};

/// `lift <exe> --function <hexVA> [--base <hexVA>] [--config <file>] [--out <dir>]`: rebase
/// a copy of the image to the chosen base (RT-01), lift one straight-line function to
/// `sub_<VA>.ll` at its emitted VA, and write `image.exe` (when the base changed) and
/// `manifest.txt`. This is the tracer form: a run of `mov r32, imm32` instructions followed
/// by `ret`. Anything else exits 1 with the VA and mnemonic and writes nothing. Exit codes:
/// 0 ok, 1 refused or unreadable (including a rebase or config refusal), 2 usage (including
/// a bad `--base`).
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

    // The base: --base, else config [image] base, else the default (RT-01).
    var cfg_holder: ?config.Config = null;
    defer if (cfg_holder) |*c| c.deinit();
    var cfg_base: ?u32 = null;
    if (opts.config_path) |cp| {
        var cdiag: config.ConfigError = .{};
        cfg_holder = config.load(io, gpa, cp, &cdiag) catch |e| {
            switch (e) {
                error.ConfigInvalid => err.print("lift: {f}\n", .{cdiag}) catch {},
                error.OutOfMemory => err.print("lift: config: out of memory\n", .{}) catch {},
            }
            return 1;
        };
        cfg_base = cfg_holder.?.image_base;
    }
    const chosen_base = opts.base orelse cfg_base orelse default_base;

    // Rebase a copy. Every later step reads only the copy, so every VA the emitter sees is in
    // the chosen base's coordinates (research Pitfall 8).
    const rebased = rebase.rebaseOpts(gpa, bytes, layout, chosen_base, .{}) catch |e| {
        err.print("lift: {s}: rebase refused: {s}\n", .{ opts.path, rebase.reason(e) }) catch {};
        return 1;
    };
    defer rebased.deinit(gpa);
    var rdiag: pe32.Diag = .{};
    const rinfo = pe32.identify(rebased.bytes, &rdiag) catch {
        err.print("lift: {s}: internal: rebased image is not a PE file\n", .{opts.path}) catch {};
        return 1;
    };
    const rlayout = pe32.readLayout(gpa, rebased.bytes, rinfo) catch {
        err.print("lift: {s}: internal: rebased image layout is invalid\n", .{opts.path}) catch {};
        return 1;
    };
    defer rlayout.deinit(gpa);

    // RT-01 reservability (plan 06-10, option A): the host maps the whole image span at its base, so a
    // busy span is refused here, before any output is written, for --all and --function alike.
    const span_size = rebase.sizeOfImage(rlayout);
    if (!spanReservable(chosen_base, span_size)) {
        const span_end = @as(u64, chosen_base) + span_size;
        err.print("lift: 0x{x:0>8}..0x{x:0>8}: guest range not reservable\n", .{ chosen_base, span_end }) catch {};
        return 1;
    }

    // The function VA is given in the input's coordinates; the code is emitted at VA + delta.
    const emitted_va = opts.function_va +% rebased.delta;

    // The function must be a start that `analyze` reports on the rebased copy (plan 04-04).
    // The config names VAs in the input's coordinates, so its lists move by the same delta.
    var shifted = ShiftedConfig.init(gpa, if (cfg_holder) |*c| c else null, rebased.delta) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    defer shifted.deinit(gpa);
    var built = inputs.fromLayout(gpa, rebased.bytes, rlayout, .{
        .entry_points = shifted.entry,
        .seeds = shifted.seeds,
        .skip_ranges = shifted.skip,
    }) catch |e| {
        err.print("lift: {s}: rejected: analysis inputs ({s})\n", .{ opts.path, @errorName(e) }) catch {};
        return 1;
    };
    defer built.deinit(gpa);
    var analysis = discover.discover(gpa, built.inputs) catch |e| {
        err.print("lift: {s}: discovery failed: {s}\n", .{ opts.path, @errorName(e) }) catch {};
        return 1;
    };
    defer analysis.deinit(gpa);
    if (opts.all) {
        const extern_names: []const []const u8 = if (cfg_holder) |*c| c.extern_functions else &.{};
        return liftAll(io, gpa, out, err, opts, bytes, rebased, rlayout, &analysis, extern_names, shifted.wrap, shifted.fallback, shifted.extern_dispatch, shifted.setjmp);
    }
    var starts: std.ArrayList(u32) = .empty;
    defer starts.deinit(gpa);
    var is_start = false;
    for (analysis.functions) |f| {
        starts.append(gpa, f.va) catch {
            err.print("lift: out of memory\n", .{}) catch {};
            return 1;
        };
        if (f.va == emitted_va) is_start = true;
    }
    if (!is_start) {
        err.print("lift: 0x{x:0>8}: not a function start found by analyze\n", .{opts.function_va}) catch {};
        return 1;
    }

    // Emit the module in memory. Nothing reaches disk until the whole lift succeeds.
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    const vas = [_]u32{emitted_va};
    const switches = switchesFrom(gpa, analysis.sites) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    defer gpa.free(switches);
    if (!emitModule(gpa, &w, rebased.bytes, rlayout, &vas, starts.items, switches, err)) return 1;

    var name_buf: [8]u8 = undefined;
    const va_text = ir.va8(&name_buf, emitted_va);
    var ll_buf: [32]u8 = undefined;
    const ll_name = std.fmt.bufPrint(&ll_buf, "sub_{s}.ll", .{va_text}) catch unreachable;

    std.Io.Dir.cwd().createDirPath(io, opts.out_dir) catch |e| {
        err.print("lift: {s}: cannot create output directory ({s})\n", .{ opts.out_dir, @errorName(e) }) catch {};
        return 1;
    };
    var out_dir = std.Io.Dir.cwd().openDir(io, opts.out_dir, .{}) catch |e| {
        err.print("lift: {s}: cannot open output directory ({s})\n", .{ opts.out_dir, @errorName(e) }) catch {};
        return 1;
    };
    defer out_dir.close(io);

    // The rebased image first, then the module, then the manifest that describes both.
    const image_written = rebased.delta != 0;
    if (image_written) {
        if (!writeAtomic(io, out_dir, "image.exe", rebased.bytes, err)) return 1;
        out.print("lift: wrote {s}/image.exe\n", .{opts.out_dir}) catch {};
    }
    if (!writeAtomic(io, out_dir, ll_name, w.text(), err)) return 1;

    var manifest_out = std.Io.Writer.Allocating.init(gpa);
    defer manifest_out.deinit();
    writeManifest(&manifest_out.writer, bytes, opts.function_va, emitted_va, rebased, ll_name, image_written) catch {
        err.print("lift: cannot build the manifest\n", .{}) catch {};
        return 1;
    };
    if (!writeAtomic(io, out_dir, "manifest.txt", manifest_out.written(), err)) return 1;

    out.print("lift: wrote {s}/{s}\n", .{ opts.out_dir, ll_name }) catch {};
    out.print("lift: wrote {s}/manifest.txt\n", .{opts.out_dir}) catch {};
    return 0;
}

/// True when base..base+size can be mapped at its exact address in this process (plan 06-10, RT-01).
/// Probes with MAP_FIXED_NOREPLACE and unmaps at once. A kernel that ignores the flag and returns another
/// address counts as busy. Non-Linux hosts are not probed and report reservable.
fn spanReservable(base: u32, size: u64) bool {
    if (builtin.os.tag != .linux) return true;
    const len = std.math.cast(usize, size) orelse return false;
    const want: usize = base;
    const mem = std.posix.mmap(
        @ptrFromInt(want),
        len,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true },
        -1,
        0,
    ) catch return false;
    std.posix.munmap(mem);
    return @intFromPtr(mem.ptr) == want;
}

/// `lift <exe> --all`: every function start analyze finds on the rebased copy is emitted in whole-program
/// mode (`emitModuleWhole`: a refused instruction is a trap, plan 06-03). The starts are split into units
/// of `whole.functions_per_unit` in ascending VA order (plan 06-04), each unit a module of its own, with the
/// dispatch table, the funcs header, the refusals list and the manifest beside them (plans 01, 03, 04).
/// Nothing reaches disk until every unit has been emitted. `wrapped` is the sorted `[wrap] functions`
/// list in the emitted coordinates (plan 06-05); every entry must be a function start of this set.
fn liftAll(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    opts: Options,
    input: []const u8,
    rebased: rebase.Rebased,
    rlayout: pe32.Layout,
    analysis: *const discover.Analysis,
    extern_names: []const []const u8,
    wrapped: []const u32,
    forced_fallback: []const u32,
    extern_dispatch: []const u32,
    sj: ?setjmp.Config,
) u8 {
    const raw = gpa.alloc(u32, analysis.functions.len) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    defer gpa.free(raw);
    for (analysis.functions, raw) |f, *o| o.* = f.va;
    const vas = whole.sortedUnique(gpa, raw) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    defer gpa.free(vas);
    if (vas.len == 0) {
        err.print("lift: {s}: analyze found no function starts; nothing to write\n", .{opts.path}) catch {};
        return 1;
    }
    // A wrap VA that is not a function of the set is a config error, checked before any unit is emitted.
    // It is reported in the config file's coordinates (the input's), with the key named.
    if (whole.firstUnknownWrap(vas, wrapped)) |bad| {
        err.print("lift: config: {s}: wrap.functions: 0x{x:0>8} is not a function start found by analyze\n", .{
            opts.config_path orelse "(no config)", bad -% rebased.delta,
        }) catch {};
        return 1;
    }
    // The same check for `[fallback] functions` (plan 06-08b): a fallback VA must be a function start, or
    // an `[output] extern_dispatch` VA whose body the host keeps.
    for (forced_fallback) |bad| {
        if (std.mem.indexOfScalar(u32, vas, bad) != null) continue;
        if (std.mem.indexOfScalar(u32, extern_dispatch, bad) != null) continue;
        err.print("lift: config: {s}: fallback.functions: 0x{x:0>8} is not a function start found by analyze\n", .{
            opts.config_path orelse "(no config)", bad -% rebased.delta,
        }) catch {};
        return 1;
    }

    // `[setjmp]`: both routines must be starts, and a wrapped or fallback one would not get its new body.
    if (sj) |c| {
        const pair = [_]u32{ c.setjmp, c.longjmp };
        for (pair) |va| {
            const why = if (std.mem.indexOfScalar(u32, vas, va) == null)
                "is not a function start found by analyze (add it to seeds.functions)"
            else if (std.mem.indexOfScalar(u32, wrapped, va) != null)
                "is also in wrap.functions"
            else if (std.mem.indexOfScalar(u32, forced_fallback, va) != null)
                "is also in fallback.functions"
            else
                continue;
            err.print("lift: config: {s}: setjmp: 0x{x:0>8} {s}\n", .{
                opts.config_path orelse "(no config)", va -% rebased.delta, why,
            }) catch {};
            return 1;
        }
    }

    // `[output] extern_dispatch` (generic): a mid-function entry is never a function start. A listed VA
    // that analyze found as a start is a config error, checked before any unit is emitted.
    if (whole.firstStartIn(vas, extern_dispatch)) |bad| {
        err.print("lift: config: {s}: output.extern_dispatch: 0x{x:0>8} is a function start found by analyze\n", .{
            opts.config_path orelse "(no config)", bad -% rebased.delta,
        }) catch {};
        return 1;
    }

    const switches = switchesFrom(gpa, analysis.sites) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    defer gpa.free(switches);
    var traps: std.ArrayList(whole.Trap) = .empty;
    defer traps.deinit(gpa);
    var fallbacks: std.ArrayList(whole.Fallback) = .empty;
    defer fallbacks.deinit(gpa);

    // Units of `functions_per_unit` starts in ascending VA order. Every unit sees the full start list, so
    // a call into another unit is a declared external, not a missing function.
    const unit_count = (vas.len + whole.functions_per_unit - 1) / whole.functions_per_unit;
    // One slot more than the function units: the lifted `[output] extern_dispatch` bodies.
    const unit_texts = gpa.alloc([]const u8, unit_count + 1) catch {
        err.print("lift: out of memory\n", .{}) catch {};
        return 1;
    };
    var made: usize = 0;
    defer {
        for (unit_texts[0..made]) |t| gpa.free(t);
        gpa.free(unit_texts);
    }
    while (made < unit_count) : (made += 1) {
        const lo = made * whole.functions_per_unit;
        const hi = @min(lo + whole.functions_per_unit, vas.len);
        var w = ir.Writer.init(gpa);
        defer w.deinit();
        w.sj.config = sj;
        if (!emitModuleWhole(gpa, &w, rebased.bytes, rlayout, vas[lo..hi], vas, switches, @intCast(made), wrapped, opts.trace_enter, forced_fallback, &traps, &fallbacks, err)) return 1;
        unit_texts[made] = gpa.dupe(u8, w.text()) catch {
            err.print("lift: out of memory\n", .{}) catch {};
            return 1;
        };
    }

    // The `[output] extern_dispatch` bodies go in a unit of their own, after the function units, so those
    // are the same text with and without the list. The unit is written only when it defines something.
    var lifted_extern: usize = 0;
    if (extern_dispatch.len > 0) {
        const known = std.mem.concat(gpa, u32, &.{ vas, extern_dispatch }) catch {
            err.print("lift: out of memory\n", .{}) catch {};
            return 1;
        };
        defer gpa.free(known);
        const fallbacks_before = fallbacks.items.len;
        var w = ir.Writer.init(gpa);
        defer w.deinit();
        if (!emitModuleMode(gpa, &w, rebased.bytes, rlayout, extern_dispatch, known, switches, .{
            .whole_program = true,
            .unit = @intCast(made),
            .traps = &traps,
            .wrapped = wrapped,
            .trace_enter = opts.trace_enter,
            .forced_fallback = forced_fallback,
            .fallbacks = &fallbacks,
            .mid_function = true,
        }, err)) return 1;
        lifted_extern = extern_dispatch.len - (fallbacks.items.len - fallbacks_before);
        if (lifted_extern > 0) {
            unit_texts[made] = gpa.dupe(u8, w.text()) catch {
                err.print("lift: out of memory\n", .{}) catch {};
                return 1;
            };
            made += 1;
        }
        out.print("lift: extern_dispatch: {d} of {d} bodies lifted\n", .{ lifted_extern, extern_dispatch.len }) catch {};
    }

    // The entry point of the rebased image: the function the host starts (recomp_entry_va).
    const program: whole.Program = .{
        .units = unit_texts[0..made],
        .vas = vas,
        .entry_va = rlayout.image_base +% rlayout.entry_rva,
        .input = input,
        .rebased = rebased,
        .traps = traps.items,
        .extern_names = extern_names,
        .wrapped = wrapped,
        .fallbacks = fallbacks.items,
        .extern_dispatch = extern_dispatch,
        .setjmp = sj != null,
    };

    std.Io.Dir.cwd().createDirPath(io, opts.out_dir) catch |e| {
        err.print("lift: {s}: cannot create output directory ({s})\n", .{ opts.out_dir, @errorName(e) }) catch {};
        return 1;
    };
    var out_dir = std.Io.Dir.cwd().openDir(io, opts.out_dir, .{}) catch |e| {
        err.print("lift: {s}: cannot open output directory ({s})\n", .{ opts.out_dir, @errorName(e) }) catch {};
        return 1;
    };
    defer out_dir.close(io);
    if (!whole.writeProgram(io, gpa, out_dir, opts.out_dir, program, out, err)) return 1;
    return 0;
}

/// The manifest for one lift (RT-01). Fixed key order, no timestamps, no paths. The digest
/// is over the input bytes as read, before any rebase.
fn writeManifest(
    w: *std.Io.Writer,
    input: []const u8,
    function_va: u32,
    emitted_va: u32,
    rebased: rebase.Rebased,
    ll_name: []const u8,
    image_written: bool,
) std.Io.Writer.Error!void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(input, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);

    var b_orig: [10]u8 = undefined;
    var b_linked: [10]u8 = undefined;
    var b_delta: [10]u8 = undefined;
    var b_in: [10]u8 = undefined;
    var b_out: [10]u8 = undefined;
    var dec: [16]u8 = undefined;
    var func: [24]u8 = undefined;
    const highlow = std.fmt.bufPrint(&dec, "{d}", .{rebased.highlow_applied}) catch unreachable;
    const func_text = std.fmt.bufPrint(&func, "{s}->{s}", .{
        manifest.hex32(&b_in, function_va),
        manifest.hex32(&b_out, emitted_va),
    }) catch unreachable;

    const fields = [_]manifest.Field{
        .{ .key = "manifest_version", .value = "1" },
        .{ .key = "tool", .value = "pe-recomp" },
        .{ .key = "zig", .value = builtin.zig_version_string },
        .{ .key = "input_sha256", .value = hex[0..] },
        .{ .key = "profile", .value = "recomp32" },
        .{ .key = "original_image_base", .value = manifest.hex32(&b_orig, rebased.original_base) },
        .{ .key = "linked_image_base", .value = manifest.hex32(&b_linked, rebased.linked_base) },
        .{ .key = "delta", .value = manifest.hex32(&b_delta, rebased.delta) },
        .{ .key = "highlow_applied", .value = highlow },
        .{ .key = "function", .value = func_text },
        .{ .key = "output", .value = ll_name },
        .{ .key = "image_written", .value = if (image_written) "1" else "0" },
    };
    try manifest.write(w, &fields);
}

/// Parse `lift` arguments. Returns an exit code when the run must stop, else null.
/// Path and options may come in any order; a missing path or `--function` is a usage error.
fn parseArgs(err: *std.Io.Writer, args: []const []const u8, opts: *Options) ?u8 {
    var path_opt: ?[]const u8 = null;
    var function_given = false;
    var out_given = false;
    var base_given = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--function")) {
            if (function_given) return usageError(err, "--function given more than once");
            const value = takeValue(args, &i) orelse return usageError(err, "--function needs a hex address");
            opts.function_va = parseHexVa(value) orelse return usageError(err, "--function is not a 32-bit hex address");
            function_given = true;
        } else if (std.mem.eql(u8, arg, "--all")) {
            if (opts.all) return usageError(err, "--all given more than once");
            opts.all = true;
        } else if (std.mem.eql(u8, arg, "--trace-enter")) {
            if (opts.trace_enter) return usageError(err, "--trace-enter given more than once");
            opts.trace_enter = true;
        } else if (std.mem.eql(u8, arg, "--out")) {
            if (out_given) return usageError(err, "--out given more than once");
            opts.out_dir = takeValue(args, &i) orelse return usageError(err, "--out needs a directory");
            out_given = true;
        } else if (std.mem.eql(u8, arg, "--base")) {
            if (base_given) return usageError(err, "--base given more than once");
            const value = takeValue(args, &i) orelse return usageError(err, "--base needs a hex address");
            const base = parseHexVa(value) orelse return usageError(err, "--base is not a 32-bit hex address");
            if (config.baseProblem(base)) |why| {
                err.print("lift: --base 0x{x:0>8}: {s}; {s}\n", .{ base, why, usage }) catch {};
                return 2;
            }
            opts.base = base;
            base_given = true;
        } else if (std.mem.eql(u8, arg, "--config")) {
            if (opts.config_path != null) return usageError(err, "--config given more than once");
            opts.config_path = takeValue(args, &i) orelse return usageError(err, "--config needs a path");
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
    if (function_given and opts.all) return usageError(err, "--function and --all are exclusive");
    if (!function_given and !opts.all) return usageError(err, "--function or --all is required");
    if (opts.trace_enter and !opts.all) return usageError(err, "--trace-enter needs --all");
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

const EmitError = std.Io.Writer.Error || std.mem.Allocator.Error || error{ Refused, Inconsistent };

/// How a module is emitted: function mode (the default, Phase 4 contract) or whole-program mode, where
/// a refusal becomes a trap and each trap is recorded for `refusals.txt` (plan 06-03).
const Mode = struct {
    whole_program: bool = false,
    /// The unit index the recorded traps belong to. Whole-program emission only.
    unit: u32 = 0,
    traps: ?*std.ArrayList(whole.Trap) = null,
    /// Wrapped function starts (plan 06-05), sorted, in the emitted coordinates. Whole-program only.
    wrapped: []const u32 = &.{},
    /// `--trace-enter` (plan 06-06): one `recomp_trace_enter` call per function entry, declared once per unit.
    trace_enter: bool = false,
    /// `[fallback] functions` (plan 06-08b, D-18), sorted, in the emitted coordinates. Whole-program only.
    forced_fallback: []const u32 = &.{},
    /// The fallback functions of this unit (plan 06-08b). Whole-program only; null in function mode.
    fallbacks: ?*std.ArrayList(whole.Fallback) = null,
    /// The VAs are `[output] extern_dispatch` entries, not function starts. One that cannot be lifted
    /// without a trap is a fallback: no trap-stub, and no `int` trap left in the body.
    mid_function: bool = false,
};

/// The resolved table-form jumps of an analysis, as the CFG wants them (plan 05). Unresolved sites
/// are not listed: a jump without a table lowers to the dispatch. The caller frees the slice.
pub fn switchesFrom(gpa: std.mem.Allocator, sites: []const discover.Site) std.mem.Allocator.Error![]cfg_graph.Switch {
    var out: std.ArrayList(cfg_graph.Switch) = .empty;
    errdefer out.deinit(gpa);
    for (sites) |s| {
        if (!s.resolved) continue;
        const t = s.table orelse continue;
        try out.append(gpa, .{ .jmp_va = s.va, .table = t, .entries = s.entries });
    }
    return out.toOwnedSlice(gpa);
}

/// Emit one recomp32 module holding a `define` for each function VA in `vas`, after a
/// single prelude. Used by the CLI (one VA) and by the corpus runner (many). `vas` are in the
/// coordinates of `bytes` and `layout`; `starts` are the function starts and `switches` the
/// resolved table-form jumps, both from analysis. Returns false after printing a refusal to `err`;
/// the caller then discards `w`.
pub fn emitModule(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    vas: []const u32,
    starts: []const u32,
    switches: []const cfg_graph.Switch,
    err: *std.Io.Writer,
) bool {
    return emitModuleMode(gpa, w, bytes, layout, vas, starts, switches, .{}, err);
}

/// Whole-program emission (plan 06-03): the same module as `emitModule`, except that a refused
/// instruction, or a CFG refusal at one instruction, becomes a trap at its own VA and the module still
/// builds. Each trap is appended to `traps` as unit `unit`. `wrapped` is the sorted wrap list in the
/// emitted coordinates (plan 06-05): a call to a wrapped start this unit does not define is `__wrap_sub_`.
/// Returns false only for a failure that is not a trap (codeRange, an internal error, a write error),
/// after printing it to `err`.
pub fn emitModuleWhole(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    vas: []const u32,
    starts: []const u32,
    switches: []const cfg_graph.Switch,
    unit: u32,
    wrapped: []const u32,
    trace_enter: bool,
    forced_fallback: []const u32,
    traps: *std.ArrayList(whole.Trap),
    fallbacks: *std.ArrayList(whole.Fallback),
    err: *std.Io.Writer,
) bool {
    return emitModuleMode(gpa, w, bytes, layout, vas, starts, switches, .{
        .whole_program = true,
        .unit = unit,
        .traps = traps,
        .wrapped = wrapped,
        .trace_enter = trace_enter,
        .forced_fallback = forced_fallback,
        .fallbacks = fallbacks,
    }, err);
}

fn emitModuleMode(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    vas: []const u32,
    starts: []const u32,
    switches: []const cfg_graph.Switch,
    mode: Mode,
    err: *std.Io.Writer,
) bool {
    emitModuleBody(gpa, w, bytes, layout, vas, starts, switches, mode, err) catch |e| {
        if (e != error.Refused) err.print("lift: cannot build the module text ({s})\n", .{@errorName(e)}) catch {};
        return false;
    };
    return true;
}

/// Every function in `vas` is built as a CFG over `starts` (the function starts `analyze` found)
/// and emitted in order. A tail target or direct callee that no function of this module defines
/// is declared once.
fn emitModuleBody(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    vas: []const u32,
    starts: []const u32,
    switches: []const cfg_graph.Switch,
    mode: Mode,
    err: *std.Io.Writer,
) EmitError!void {
    // The callee names of this module: a wrapped start that `vas` does not define is `__wrap_sub_` (plan 06-05).
    w.callees = .{ .wrapped = mode.wrapped, .defined = vas };
    try w.comment("pe-recomp lift, profile recomp32, integer, flag and control-flow forms");
    try profile.emitPrelude(w);
    if (mode.whole_program) try profile.emitTrapDeclare(w);
    if (mode.trace_enter) try profile.emitTraceDeclare(w);
    try setjmp.emitDeclares(w);
    try alu.emitDeclares(w);
    try shifts.emitDeclares(w);
    var tails: std.ArrayList(u32) = .empty;
    defer tails.deinit(gpa);
    for (vas) |va| try emitOne(gpa, w, bytes, layout, va, starts, switches, mode, &tails, err);
    std.mem.sort(u32, tails.items, {}, std.sort.asc(u32));
    var last: ?u32 = null;
    for (tails.items) |t| {
        if (last != null and last.? == t) continue;
        last = t;
        if (std.mem.indexOfScalar(u32, vas, t) != null) continue;
        try profile.emitDeclare(w, t);
    }
    try x87.emitSupport(w);
    try profile.emitFsBaseDeclare(w);
}

/// Build and emit one function. In function mode the first refusal (from the CFG or the lowering) is
/// returned, as in Phase 4. In whole-program mode a refusal does not fail the module: the refused
/// instruction (or the instruction a CFG refusal names) becomes a trap, the CFG is built again with
/// that VA as a trap, and emission runs again. Every round adds one trap, so the loop ends when a
/// round emits without a refusal. Only that round's text is kept.
fn emitOne(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    bytes: []const u8,
    layout: pe32.Layout,
    va: u32,
    starts: []const u32,
    switches: []const cfg_graph.Switch,
    mode: Mode,
    tails: *std.ArrayList(u32),
    err: *std.Io.Writer,
) EmitError!void {
    if (try setjmp.emitBody(w, va)) return;
    // A function the config puts in `[fallback] functions` is a declare with no body (plan 06-08b, D-18).
    // The decision needs no build, so it comes first.
    if (mode.whole_program and std.mem.indexOfScalar(u32, mode.forced_fallback, va) != null) {
        return emitFallback(gpa, w, va, reason_config_fallback, mode);
    }
    var trapped: std.ArrayList(emit.Trap) = .empty;
    defer trapped.deinit(gpa);
    // The messages of a round that is thrown away go here (whole-program mode only).
    var sink = std.Io.Writer.Allocating.init(gpa);
    defer sink.deinit();
    // The code range depends only on the function start, so it is read once. A start outside the
    // file-backed code is a trap-stub in whole-program mode (plan 06-04), not a module failure.
    const range = codeRange(bytes, layout, va, if (mode.whole_program) &sink.writer else err) catch |e| {
        if (!mode.whole_program) return e;
        if (mode.mid_function) return emitFallback(gpa, w, va, stub_outside_code, mode);
        return emitStub(gpa, w, va, stub_outside_code, mode);
    };
    while (true) {
        const trap_vas = try gpa.alloc(u32, trapped.items.len);
        defer gpa.free(trap_vas);
        for (trapped.items, trap_vas) |t, *o| o.* = t.va;
        var diag: cfg_graph.Diag = .{};
        var g = cfg_graph.build(gpa, .{
            .code = range.bytes,
            .code_va = range.va,
            .function_va = va,
            .starts = starts,
            .switches = switches,
            .traps = trap_vas,
            .refuse_int = mode.whole_program,
        }, &diag) catch |e| {
            // A failure that is not a trap at one instruction makes the whole function a trap-stub (plan 06-04).
            if (mode.whole_program and (e == error.TooLarge or e == error.Inconsistent)) {
                const reason = if (e == error.TooLarge) diag.reason else stub_inconsistent;
                if (mode.mid_function) return emitFallback(gpa, w, va, reason, mode);
                return emitStub(gpa, w, va, reason, mode);
            }
            if (mode.whole_program and trappable(e)) {
                try addTrap(gpa, &trapped, diag.va, diag.reason, err);
                continue;
            }
            return reportCfg(err, va, e, diag);
        };
        defer g.deinit(gpa);

        var round = ir.Writer.init(gpa);
        defer round.deinit();
        round.callees = w.callees;
        round.sj = w.sj;
        var round_tails: std.ArrayList(u32) = .empty;
        defer round_tails.deinit(gpa);
        var opts: emit.Options = .{ .whole = mode.whole_program, .trace_enter = mode.trace_enter, .traps = trapped.items };
        const round_err: *std.Io.Writer = if (mode.whole_program) &sink.writer else err;
        emit.emitFunctionWith(gpa, &round, &g, &round_tails, round_err, &opts) catch |e| {
            if (e == error.Refused and mode.whole_program) {
                try addTrap(gpa, &trapped, opts.diag.va, opts.diag.reason, err);
                continue;
            }
            return e;
        };

        // A function with any trap but a software interrupt is a fallback (plan 06-08b, D-18): its body is replaced by a declare, so
        // its text, its tail targets and its traps are dropped. The reason is the first trap in VA order.
        // An `int` stays a trap in the lifted body, at its own VA.
        if (mode.whole_program) {
            if (mode.mid_function and trapped.items.len > 0) return emitFallback(gpa, w, va, trapped.items[0].reason, mode);
            if (firstFallbackReason(trapped.items)) |reason| return emitFallback(gpa, w, va, reason, mode);
        }

        try w.append(round.text());
        try tails.appendSlice(gpa, round_tails.items);
        if (mode.traps) |list| {
            for (g.blocks) |blk| switch (blk.term) {
                .trap => |t| {
                    const reason = trapReason(trapped.items, t) orelse return error.Inconsistent;
                    try list.append(gpa, .{ .function_va = va, .va = t, .reason = reason, .unit = mode.unit });
                },
                else => {},
            };
        }
        return;
    }
}

/// Reasons of a trap-stub (plan 06-04). The TooLarge reason comes from the CFG diagnostic.
const stub_outside_code = "outside executable file-backed code";
const stub_inconsistent = "control-flow graph is inconsistent";

/// The fallback reason of a function the config names (plan 06-08b, D-18).
const reason_config_fallback = "config [fallback] functions";

/// Whole-program mode (plan 06-08b, D-18): the function at `va` is a fallback. The unit gets the declare in
/// place of the body (`declare void @sub_<VA8>()`, the name the game defines), and the function goes to the
/// fallback list. Its traps are not recorded, so refusals.txt covers lifted functions only.
fn emitFallback(gpa: std.mem.Allocator, w: *ir.Writer, va: u32, reason: []const u8, mode: Mode) EmitError!void {
    try profile.emitDeclare(w, va);
    if (mode.fallbacks) |list| try list.append(gpa, .{ .va = va, .reason = reason });
}

/// The reason of the first trap in VA order that is not a software interrupt, or null when none is.
fn firstFallbackReason(traps: []const emit.Trap) ?[]const u8 {
    var best: ?emit.Trap = null;
    for (traps) |t| {
        if (std.mem.eql(u8, t.reason, refuse.reason_int)) continue;
        if (best == null or t.va < best.?.va) best = t;
    }
    return if (best) |b| b.reason else null;
}

/// Whole-program mode: the function at `va` is a trap-stub, a body of only the entry trap, and it is
/// recorded in the trap list like any other trap (so refusals.txt and the manifest count it).
fn emitStub(gpa: std.mem.Allocator, w: *ir.Writer, va: u32, reason: []const u8, mode: Mode) EmitError!void {
    try emit.emitTrapStub(w, va, reason);
    if (mode.traps) |list| {
        try list.append(gpa, .{ .function_va = va, .va = va, .reason = reason, .unit = mode.unit });
    }
}

/// True for a CFG refusal that whole-program mode turns into a trap at its VA. An out-of-memory
/// error and the internal inconsistency error are not refusals of the lifted code.
fn trappable(e: cfg_graph.Error) bool {
    return switch (e) {
        error.OutOfMemory, error.Inconsistent => false,
        else => true,
    };
}

/// Record a trap at `va` with its fixed reason. A VA that is already trapped cannot be refused again,
/// so it is an internal error (the round would not end).
fn addTrap(gpa: std.mem.Allocator, trapped: *std.ArrayList(emit.Trap), va: u32, reason: []const u8, err: *std.Io.Writer) EmitError!void {
    for (trapped.items) |t| {
        if (t.va == va) {
            err.print("lift: 0x{x:0>8}: internal: a trapped instruction was refused again\n", .{va}) catch {};
            return error.Inconsistent;
        }
    }
    try trapped.append(gpa, .{ .va = va, .reason = reason });
}

fn trapReason(traps: []const emit.Trap, va: u32) ?[]const u8 {
    for (traps) |t| {
        if (t.va == va) return t.reason;
    }
    return null;
}

/// Print the one-line reason for a CFG refusal and return the refused error.
fn reportCfg(err: *std.Io.Writer, function_va: u32, e: cfg_graph.Error, diag: cfg_graph.Diag) EmitError {
    switch (e) {
        error.OutOfMemory => err.print("lift: out of memory\n", .{}) catch {},
        error.TooLarge => err.print("lift: 0x{x:0>8}: function has more than {d} reachable instructions\n", .{ function_va, cfg_graph.max_instructions }) catch {},
        error.Inconsistent => err.print("lift: 0x{x:0>8}: internal: control-flow graph is inconsistent\n", .{function_va}) catch {},
        else => err.print("lift: 0x{x:0>8}: {s}\n", .{ diag.va, diag.reason }) catch {},
    }
    return error.Refused;
}

/// The config lists, shifted from the input's coordinates to the rebased copy's. Owned copies, so
/// the analysis never reads a config slice after a shift is needed.
const ShiftedConfig = struct {
    entry: []u32,
    seeds: []u32,
    skip: []config.Range,
    /// `[wrap] functions` (plan 06-05), shifted and sorted ascending: the order of the funcs header lines.
    wrap: []u32,
    /// `[fallback] functions` (plan 06-08b), shifted and sorted ascending.
    fallback: []u32,
    /// `[output] extern_dispatch`, shifted and sorted ascending.
    extern_dispatch: []u32,
    /// `[setjmp]`, shifted.
    setjmp: ?setjmp.Config,

    fn init(gpa: std.mem.Allocator, c: ?*const config.Config, delta: u32) std.mem.Allocator.Error!ShiftedConfig {
        const entry = try gpa.alloc(u32, if (c) |cc| cc.entry_points.len else 0);
        errdefer gpa.free(entry);
        const seeds = try gpa.alloc(u32, if (c) |cc| cc.seeds.len else 0);
        errdefer gpa.free(seeds);
        const skip = try gpa.alloc(config.Range, if (c) |cc| cc.skip_ranges.len else 0);
        errdefer gpa.free(skip);
        const wrap = try gpa.alloc(u32, if (c) |cc| cc.wrap_functions.len else 0);
        errdefer gpa.free(wrap);
        const fallback = try gpa.alloc(u32, if (c) |cc| cc.fallback_functions.len else 0);
        errdefer gpa.free(fallback);
        const extern_dispatch = try gpa.alloc(u32, if (c) |cc| cc.extern_dispatch.len else 0);
        if (c) |cc| {
            for (cc.entry_points, entry) |v, *o| o.* = v +% delta;
            for (cc.seeds, seeds) |v, *o| o.* = v +% delta;
            for (cc.skip_ranges, skip) |r, *o| o.* = .{ .start = r.start +% delta, .end = r.end +% delta };
            for (cc.wrap_functions, wrap) |v, *o| o.* = v +% delta;
            for (cc.fallback_functions, fallback) |v, *o| o.* = v +% delta;
            for (cc.extern_dispatch, extern_dispatch) |v, *o| o.* = v +% delta;
        }
        var sj: ?setjmp.Config = if (c) |cc| cc.setjmp else null;
        if (sj) |*p| {
            p.setjmp +%= delta;
            p.longjmp +%= delta;
        }
        std.mem.sort(u32, wrap, {}, std.sort.asc(u32));
        std.mem.sort(u32, fallback, {}, std.sort.asc(u32));
        std.mem.sort(u32, extern_dispatch, {}, std.sort.asc(u32));
        return .{ .entry = entry, .seeds = seeds, .skip = skip, .wrap = wrap, .fallback = fallback, .extern_dispatch = extern_dispatch, .setjmp = sj };
    }

    fn deinit(self: *ShiftedConfig, gpa: std.mem.Allocator) void {
        gpa.free(self.entry);
        gpa.free(self.seeds);
        gpa.free(self.skip);
        gpa.free(self.wrap);
        gpa.free(self.fallback);
        gpa.free(self.extern_dispatch);
    }
};

/// The file-backed code of the executable section that holds `va`: the same clamp `analyze` uses
/// (virtual size, raw size and the file length), and the VA of its first byte. The CFG reads only
/// these bytes, so a branch outside them is refused.
const CodeRange = struct { bytes: []const u8, va: u32 };

fn codeRange(bytes: []const u8, layout: pe32.Layout, va: u32, err: *std.Io.Writer) error{Refused}!CodeRange {
    if (va < layout.image_base) return refuseOutside(err, va);
    const rva = va - layout.image_base;
    const idx = pe32.sectionForRva(layout.sections, rva) orelse return refuseOutside(err, va);
    const sec = layout.sections[idx];
    if (!pe32.isExecutable(sec.characteristics) or !pe32.hasFileBytes(sec)) return refuseOutside(err, va);
    const file_off: usize = sec.pointer_to_raw_data;
    const code_len = @min(
        @as(usize, pe32.effectiveSectionSize(sec)),
        @min(@as(usize, sec.size_of_raw_data), bytes.len -| file_off),
    );
    return .{ .bytes = bytes[file_off .. file_off + code_len], .va = layout.image_base +% sec.virtual_address };
}

fn refuseOutside(err: *std.Io.Writer, va: u32) error{Refused} {
    err.print("lift: 0x{x:0>8}: outside executable file-backed code\n", .{va}) catch {};
    return error.Refused;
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
/// No relocation directory. Test use only; the caller frees the result.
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

/// Like `buildTextPe`, plus a `.reloc` section at RVA 0x2000 (file 0x600) with one HIGHLOW
/// site at RVA 0x1001: the imm32 of a leading `mov r32, imm32`. A lifted immediate that
/// holds an address must therefore move with the image. `code` must fit in 0x200 bytes.
fn buildRelocPe(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
    var dirs: [6]pe32.DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[5] = .{ .rva = 0x2000, .size = 10 };
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_size = 0x200, .virtual_address = 0x1000, .size_of_raw_data = 0x200, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 },
            .{ .name = ".reloc", .virtual_size = 10, .virtual_address = 0x2000, .size_of_raw_data = 10, .pointer_to_raw_data = 0x600, .characteristics = 0x42000040 },
        },
        .dirs = &dirs,
        .file_len = 0x60A,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], code);
    relocs.put32(bytes, 0x600, 0x1000); // block page RVA
    relocs.put32(bytes, 0x604, 10); // block size: 8 + one entry
    relocs.put16(bytes, 0x608, 0x3001); // HIGHLOW at offset 0x001
    return bytes;
}

/// Temporary tree for one CLI run: the input in in/game.exe and the output folder out/.
/// The caller frees both returned paths.
const Tree = struct { exe: [:0]u8, out: [:0]u8 };

fn setupTree(gpa: std.mem.Allocator, io: std.Io, tmp: *testing.TmpDir, image: []const u8) !Tree {
    try tmp.dir.createDir(io, "in", .default_dir);
    try tmp.dir.createDir(io, "out", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    errdefer gpa.free(exe);
    const out_dir = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    return .{ .exe = exe, .out = out_dir };
}

test "the tool itself does not occupy a game-sized span at 0x00400000 (RT-01)" {
    try std.testing.expect(spanReservable(0x0040_0000, 0x0100_0000));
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

test "lift refuses a busy guest span: names the range, exits 1 and writes no file (RT-01, plan 06-10)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    // Occupy the page at the fixture's own base so the span is busy in this process. The fixed
    // mapping is probed the same way the lift probes it; if this process cannot take the page, skip.
    const busy = std.posix.mmap(
        @ptrFromInt(0x00400000),
        std.heap.page_size_min,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED_NOREPLACE = true },
        -1,
        0,
    ) catch return error.SkipZigTest;
    defer std.posix.munmap(busy);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "lift: 0x00400000..0x") != null);
    try testing.expect(std.mem.indexOf(u8, errw.written(), "guest range not reservable\n") != null);
    try testing.expectEqual(@as(usize, 0), out_w.written().len);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_00401000.ll", .{})));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/manifest.txt", .{})));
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
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    // The fixture is linked at 0x00400000; --base names that base, so nothing moves.
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree.out };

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
    const obj_path = try std.fs.path.join(gpa, &.{ tree.out, "sub_00401000.o" });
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

test "lift refuses an instruction outside the supported forms: names the VA and mnemonic, writes no file" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 00 00 00 = mov eax, 0; F4 = hlt (a privileged form, refused); C3 = ret.
    const code = [_]u8{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0xF4, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "lift: 0x00401005: unsupported hlt: trap instruction (Phase 6)\n") != null);
    try testing.expectEqual(@as(usize, 0), out_w.written().len);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_00401000.ll", .{})));
}

test "lift refuses each form in the refusal list by name with its reason, exits 1 and writes no file" {
    const gpa = testing.allocator;
    const io = testing.io;
    // Each row is one refused form placed after `mov eax, 0` (5 bytes), so the refused instruction is
    // at 0x00401005 and the function ends in ret. The line is the exact refusal the CLI prints.
    const rows = [_]struct { bytes: []const u8, line: []const u8 }{
        .{ .bytes = &.{0xCC}, .line = "lift: 0x00401005: unsupported int3: software interrupt\n" },
        .{ .bytes = &.{ 0xCD, 0x80 }, .line = "lift: 0x00401005: unsupported int: software interrupt\n" },
        .{ .bytes = &.{0xEC}, .line = "lift: 0x00401005: unsupported in: port I/O\n" },
        .{ .bytes = &.{0xFA}, .line = "lift: 0x00401005: unsupported cli: interrupt flag\n" },
        .{ .bytes = &.{0x37}, .line = "lift: 0x00401005: unsupported aaa: BCD (not in Phase 4 set)\n" },
        .{ .bytes = &.{ 0x62, 0x00 }, .line = "lift: 0x00401005: unsupported bound: system or segment instruction\n" },
        .{ .bytes = &.{ 0x8E, 0xE0 }, .line = "lift: 0x00401005: unsupported mov: segment register move\n" },
        .{ .bytes = &.{ 0xCF }, .line = "lift: 0x00401005: unsupported iretd: far control transfer\n" },
        .{ .bytes = &.{ 0x0F, 0xA2 }, .line = "lift: 0x00401005: unsupported cpuid: CPU identification or timing\n" },
        .{ .bytes = &.{ 0xC8, 0x10, 0x00, 0x01 }, .line = "lift: 0x00401005: unsupported enter: enter with nesting level above 0 (not lifted)\n" },
        .{ .bytes = &.{ 0xD9, 0xFA }, .line = "lift: 0x00401005: unsupported fsqrt: x87 (Phase 5)\n" },
        .{ .bytes = &.{ 0x0F, 0x58, 0xC1 }, .line = "lift: 0x00401005: unsupported addps: SSE or MMX (later phase)\n" },
        .{ .bytes = &.{ 0xF0, 0x01, 0x08 }, .line = "lift: 0x00401005: unsupported add: lock prefix\n" },
        .{ .bytes = &.{ 0x67, 0x8B, 0x00 }, .line = "lift: 0x00401005: unsupported mov: 16-bit address size\n" },
        .{ .bytes = &.{ 0x65, 0xA1, 0x00, 0x00, 0x00, 0x00 }, .line = "lift: 0x00401005: unsupported mov: gs segment is not supported yet\n" },
        .{ .bytes = &.{ 0x36, 0x8B, 0x00 }, .line = "lift: 0x00401005: unsupported mov: segment override ss is not supported yet\n" },
        .{ .bytes = &.{ 0xF3, 0xC3 }, .line = "lift: 0x00401005: unsupported ret: rep prefix on a non-string instruction\n" },
        .{ .bytes = &.{ 0x0F, 0xA3, 0xC8 }, .line = "lift: 0x00401005: unsupported bt: not in the Phase 4 instruction set\n" },
    };
    for (rows) |row| {
        var code: [16]u8 = @splat(0xC3);
        code[0..5].* = .{ 0xB8, 0x00, 0x00, 0x00, 0x00 };
        @memcpy(code[5 .. 5 + row.bytes.len], row.bytes);
        code[5 + row.bytes.len] = 0xC3;
        const image = try buildTextPe(gpa, code[0 .. 6 + row.bytes.len]);
        defer gpa.free(image);

        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const tree = try setupTree(gpa, io, &tmp, image);
        defer gpa.free(tree.exe);
        defer gpa.free(tree.out);
        const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree.out };

        var out_w = std.Io.Writer.Allocating.init(gpa);
        defer out_w.deinit();
        var errw = std.Io.Writer.Allocating.init(gpa);
        defer errw.deinit();
        const rc = runWith(io, gpa, &out_w.writer, &errw.writer, &args);
        if (rc != 1) {
            std.debug.print("refusal row {x}: exit {d}, wanted 1; stderr: {s}", .{ row.bytes, rc, errw.written() });
            return error.TestExpectedRefusal;
        }
        if (std.mem.indexOf(u8, errw.written(), row.line) == null) {
            std.debug.print("refusal row {x}: wanted {s}got {s}", .{ row.bytes, row.line, errw.written() });
            return error.TestExpectedRefusalLine;
        }
        try testing.expectEqual(@as(usize, 0), out_w.written().len);
        try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_00401000.ll", .{})));
    }
}

test "lift --all: a refused instruction exits 0 and writes refusals.txt; --function on the same fixture exits 1 and writes nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 00 00 00 = mov eax, 0; F4 = hlt (refused, at 0x00401005); C3 = ret.
    const code = [_]u8{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0xF4, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const all_args = [_][]const u8{ tree.exe, "--all", "--base", "0x00400000", "--out", tree.out };
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out_w.writer, &errw.writer, &all_args));
    // The function holds a trap, so it is a fallback (plan 06-08b, D-18): refusals.txt lists lifted functions
    // only (empty here), and fallback.txt gives the function and its first trap's reason.
    const refusals = try tmp.dir.readFileAlloc(io, "out/refusals.txt", gpa, .unlimited);
    defer gpa.free(refusals);
    try testing.expectEqualStrings("", refusals);
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fallback);
    try testing.expectEqualStrings("0x00401000 trap instruction (Phase 6)\n", fallback);
    _ = try tmp.dir.statFile(io, "out/units/unit_0000.ll", .{});
    try testing.expect(std.mem.indexOf(u8, out_w.written(), "lift: wrote ") != null);

    // The same fixture in function mode: the refusal stays an error, exit 1, and no file is written.
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    const tree2 = try setupTree(gpa, io, &tmp2, image);
    defer gpa.free(tree2.exe);
    defer gpa.free(tree2.out);
    const fn_args = [_][]const u8{ tree2.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree2.out };
    var out_w2 = std.Io.Writer.Allocating.init(gpa);
    defer out_w2.deinit();
    var errw2 = std.Io.Writer.Allocating.init(gpa);
    defer errw2.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w2.writer, &errw2.writer, &fn_args));
    try testing.expect(std.meta.isError(tmp2.dir.statFile(io, "out/refusals.txt", .{})));
    try testing.expect(std.meta.isError(tmp2.dir.statFile(io, "out/sub_00401000.ll", .{})));
}

test "lift lowers an es-prefixed load as flat memory (segment writes are refused, es reads are not)" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 00 00 00 = mov eax, 0; 26 8B 00 = mov eax, es:[eax]; C3 = ret.
    const code = [_]u8{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0x26, 0x8B, 0x00, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree.out };
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expectEqual(@as(usize, 0), errw.written().len);
    const ll = try tmp.dir.readFileAlloc(io, "out/sub_00401000.ll", gpa, .unlimited);
    defer gpa.free(ll);
    try testing.expect(std.mem.indexOf(u8, ll, "define void @sub_00401000() {\n") != null);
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

test "lift default base 0x10000000: rebases the image, moves the lifted immediate, writes image.exe and manifest" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 10 40 00 = mov eax, 0x00401000 (an address, relocated); C3 = ret.
    const code = [_]u8{ 0xB8, 0x00, 0x10, 0x40, 0x00, 0xC3 };
    const image = try buildRelocPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--out", tree.out };

    var out1 = std.Io.Writer.Allocating.init(gpa);
    defer out1.deinit();
    var err1 = std.Io.Writer.Allocating.init(gpa);
    defer err1.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out1.writer, &err1.writer, &args));
    try testing.expectEqual(@as(usize, 0), err1.written().len);

    // Emitted at VA + delta: 0x00401000 + 0x0FC00000 = 0x10001000.
    const ll1 = try tmp.dir.readFileAlloc(io, "out/sub_10001000.ll", gpa, .unlimited);
    defer gpa.free(ll1);
    try testing.expect(std.mem.indexOf(u8, ll1, "define void @sub_10001000() {\n") != null);
    // The immediate is an address, so it moved with the image: 0x00401000 + delta.
    const moved: i32 = @bitCast(@as(u32, 0x10001000));
    const store_line = try std.fmt.allocPrint(gpa, "  store i32 {d}, ptr %r_eax, align 4\n", .{moved});
    defer gpa.free(store_line);
    try testing.expect(std.mem.indexOf(u8, ll1, store_line) != null);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_00401000.ll", .{})));

    // image.exe carries the new ImageBase and the rebased word.
    const img = try tmp.dir.readFileAlloc(io, "out/image.exe", gpa, .unlimited);
    defer gpa.free(img);
    try testing.expectEqual(@as(u32, 0x10000000), std.mem.readInt(u32, img[180..184], .little));
    try testing.expectEqual(@as(u32, 0x10001000), std.mem.readInt(u32, img[0x401..][0..4], .little));

    // The manifest: fixed key order, both bases, the delta, the count, and the input digest.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(image, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    const expected_manifest = try std.fmt.allocPrint(gpa,
        "manifest_version=1\n" ++
            "tool=pe-recomp\n" ++
            "zig={s}\n" ++
            "input_sha256={s}\n" ++
            "profile=recomp32\n" ++
            "original_image_base=0x00400000\n" ++
            "linked_image_base=0x10000000\n" ++
            "delta=0x0fc00000\n" ++
            "highlow_applied=1\n" ++
            "function=0x00401000->0x10001000\n" ++
            "output=sub_10001000.ll\n" ++
            "image_written=1\n",
        .{ builtin.zig_version_string, hex[0..] },
    );
    defer gpa.free(expected_manifest);
    const man1 = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man1);
    try testing.expectEqualStrings(expected_manifest, man1);

    // Same input and options again: manifest and module are byte-identical.
    var out2 = std.Io.Writer.Allocating.init(gpa);
    defer out2.deinit();
    var err2 = std.Io.Writer.Allocating.init(gpa);
    defer err2.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out2.writer, &err2.writer, &args));
    const ll2 = try tmp.dir.readFileAlloc(io, "out/sub_10001000.ll", gpa, .unlimited);
    defer gpa.free(ll2);
    const man2 = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man2);
    try testing.expectEqualSlices(u8, ll1, ll2);
    try testing.expectEqualSlices(u8, man1, man2);
}

test "lift config [image] base 0x20000000 is used when --base is absent" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x00, 0x10, 0x40, 0x00, 0xC3 };
    const image = try buildRelocPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[image]\nbase = 0x20000000\n" });
    const cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--config", cfg, "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out_w.writer, &errw.writer, &args));

    // 0x00401000 + (0x20000000 - 0x00400000) = 0x20001000.
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_10001000.ll", .{})));
    const ll = try tmp.dir.readFileAlloc(io, "out/sub_20001000.ll", gpa, .unlimited);
    defer gpa.free(ll);
    try testing.expect(std.mem.indexOf(u8, ll, "define void @sub_20001000() {\n") != null);
    const man = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man);
    try testing.expect(std.mem.indexOf(u8, man, "linked_image_base=0x20000000\n") != null);
    try testing.expect(std.mem.indexOf(u8, man, "delta=0x1fc00000\n") != null);
}

test "lift --base wins over config [image] base" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x00, 0x10, 0x40, 0x00, 0xC3 };
    const image = try buildRelocPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[image]\nbase = 0x20000000\n" });
    const cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x10000000", "--config", cfg, "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_20001000.ll", .{})));
    const ll = try tmp.dir.readFileAlloc(io, "out/sub_10001000.ll", gpa, .unlimited);
    defer gpa.free(ll);
    try testing.expect(std.mem.indexOf(u8, ll, "define void @sub_10001000() {\n") != null);
}

test "lift config with an unknown key in [image] exits 1 and names the key, writing nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x00, 0x10, 0x40, 0x00, 0xC3 };
    const image = try buildRelocPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[image]\nbse = 0x20000000\n" });
    const cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--config", cfg, "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "image.bse") != null);
    try testing.expectEqual(@as(usize, 0), out_w.written().len);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/manifest.txt", .{})));
}

test "lift --base rejects zero and an unaligned base with exit 2, naming the flag" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x00, 0x10, 0x40, 0x00, 0xC3 };
    const image = try buildRelocPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    for ([_][]const u8{ "0x0", "0x10001000" }) |bad| {
        const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", bad, "--out", tree.out };
        var out_w = std.Io.Writer.Allocating.init(gpa);
        defer out_w.deinit();
        var errw = std.Io.Writer.Allocating.init(gpa);
        defer errw.deinit();
        try testing.expectEqual(@as(u8, 2), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
        try testing.expect(std.mem.indexOf(u8, errw.written(), "--base") != null);
    }
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/manifest.txt", .{})));
}

test "lift with --base 0x00400000 on an image with no relocations writes no image.exe and says image_written=0" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--base", "0x00400000", "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 0), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/image.exe", .{})));
    const man = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man);
    try testing.expect(std.mem.indexOf(u8, man, "delta=0x00000000\n") != null);
    try testing.expect(std.mem.indexOf(u8, man, "image_written=0\n") != null);
}

test "lift default base on an image with no relocation directory is refused by the rebase and writes nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    const code = [_]u8{ 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 };
    const image = try buildTextPe(gpa, &code);
    defer gpa.free(image);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tree = try setupTree(gpa, io, &tmp, image);
    defer gpa.free(tree.exe);
    defer gpa.free(tree.out);
    const args = [_][]const u8{ tree.exe, "--function", "0x00401000", "--out", tree.out };

    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "rebase refused: image has no base relocation directory") != null);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/sub_10001000.ll", .{})));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/image.exe", .{})));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/manifest.txt", .{})));
}
