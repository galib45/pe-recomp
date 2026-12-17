//! Env-gated tests on the user's own thotd.exe (PE_RECOMP_GAME). The game file is read only. Every
//! file derived from it goes into a scratch directory the test creates under the system temporary
//! directory and removes at the end; nothing is written into the repository tree.
//!
//! Without PE_RECOMP_GAME each test prints `skipped: PE_RECOMP_GAME not set` and passes. With the
//! variable set to a file that cannot be read, the test fails.

const std = @import("std");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");
const rebase = @import("../pe/rebase.zig");
const lift = @import("../lift.zig");
const decode = @import("../x86/decode.zig");
const ir = @import("ir.zig");
const corpus = @import("corpus.zig");

/// The thotd executable, read into memory with its layout.
const Game = struct {
    path: []const u8,
    bytes: []u8,
    layout: pe32.Layout,

    /// Null when PE_RECOMP_GAME is unset (the message is printed and the test passes).
    fn load(gpa: std.mem.Allocator) !?Game {
        const ptr = std.c.getenv("PE_RECOMP_GAME") orelse {
            std.debug.print("skipped: PE_RECOMP_GAME not set\n", .{});
            return null;
        };
        const path = std.mem.span(ptr);
        const bytes = std.Io.Dir.cwd().readFileAlloc(testing.io, path, gpa, .unlimited) catch |e| {
            std.debug.print("PE_RECOMP_GAME is set but {s} cannot be read: {s}\n", .{ path, @errorName(e) });
            return error.GameUnreadable;
        };
        errdefer gpa.free(bytes);
        var diag: pe32.Diag = .{};
        const info = try pe32.identify(bytes, &diag);
        const layout = try pe32.readLayout(gpa, bytes, info);
        return .{ .path = path, .bytes = bytes, .layout = layout };
    }

    fn deinit(self: Game, gpa: std.mem.Allocator) void {
        self.layout.deinit(gpa);
        gpa.free(self.bytes);
    }

    /// `len` bytes of the file at linked VA `va`.
    fn functionBytes(self: Game, va: u32, len: usize) ![]const u8 {
        const off = pe32.rvaToOffset(self.layout.sections, va - self.layout.image_base) orelse return error.NotInFile;
        return self.bytes[@as(usize, off)..][0..len];
    }
};

/// A directory the test creates under the system temporary directory and removes at the end.
const Scratch = struct {
    parent: std.Io.Dir,
    name: []u8,
    dir: std.Io.Dir,
    path: []u8,

    fn create(gpa: std.mem.Allocator, io: std.Io) !Scratch {
        const root: []const u8 = if (std.c.getenv("TMPDIR")) |p| std.mem.span(p) else "/tmp";
        var rnd: [8]u8 = undefined;
        io.random(&rnd);
        const name = try std.fmt.allocPrint(gpa, "pe-recomp-game-{x:0>16}", .{std.mem.readInt(u64, &rnd, .little)});
        errdefer gpa.free(name);
        var parent = try std.Io.Dir.openDirAbsolute(io, root, .{});
        errdefer parent.close(io);
        try parent.createDir(io, name, .default_dir);
        const dir = try parent.openDir(io, name, .{});
        errdefer dir.close(io);
        const path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ root, name });
        return .{ .parent = parent, .name = name, .dir = dir, .path = path };
    }

    fn destroy(self: *Scratch, gpa: std.mem.Allocator, io: std.Io) void {
        self.dir.close(io);
        self.parent.deleteTree(io, self.name) catch {};
        self.parent.close(io);
        gpa.free(self.name);
        gpa.free(self.path);
    }
};

/// The defined-flag mask of a function: the status bits that no instruction in its bytes leaves
/// undefined. Zydis reports the undefined flags of each instruction; a bit that any writer leaves
/// undefined is removed, and a bit no writer touches is kept.
fn derivedMask(code: []const u8, va: u32) !u32 {
    var mask: u32 = decode.cpu_status;
    var off: usize = 0;
    while (off < code.len) {
        const r = decode.decodeOne(code[off..], va +% @as(u32, @intCast(off)));
        if (!r.ok) return error.Undecodable;
        mask &= ~decode.cpuFlagMasks(&r.insn).undefined;
        off += r.insn.length;
    }
    return mask;
}

/// 0x00426E68 (21 bytes): `shl eax, 3` leaves OF and AF undefined (the count is three), so they
/// are not compared. CF PF ZF SF are defined by every writer in the function.
pub const mask_426e68: u32 = 0x0C5;
/// 0x0047694C (72 bytes): imul, sar and shl leave SF, ZF, PF, AF or OF undefined, so only CF is
/// compared. The sbb reads the carry that the shl leaves.
pub const mask_47694c: u32 = 0x001;

/// Restrict the table index to 0..3: 0x00426E68 is a table read indexed by eax (`shl eax, 3`).
fn constrainTableIndex(regs: *[7]u32) void {
    regs[0] &= 3;
}

const Target = struct {
    name: []const u8,
    tag: []const u8,
    va: u32,
    len: usize,
    mask: u32,
    constrain: ?*const fn (*[7]u32) void,
};

const targets = [_]Target{
    .{ .name = "0x00426E68", .tag = "426e68", .va = 0x00426E68, .len = 21, .mask = mask_426e68, .constrain = &constrainTableIndex },
    .{ .name = "0x0047694C", .tag = "47694c", .va = 0x0047694C, .len = 72, .mask = mask_47694c, .constrain = null },
};

test "thotd: 0x00426E68 and 0x0047694C at the linked base match the native CPU on every vector" {
    const gpa = testing.allocator;
    const io = testing.io;
    const game = (try Game.load(gpa)) orelse return;
    defer game.deinit(gpa);

    var scratch = try Scratch.create(gpa, io);
    defer scratch.destroy(gpa, io);
    const oracle = try corpus.buildOracle(gpa, io, scratch.path);
    defer gpa.free(oracle);

    try scratch.dir.createDir(io, "linked", .default_dir);
    const out_path = try corpus.joinPath(gpa, scratch.path, "linked");
    defer gpa.free(out_path);

    for (targets) |t| {
        // The recorded mask must be what the decoder says the function's writers leave defined.
        const derived = try derivedMask(try game.functionBytes(t.va, t.len), t.va);
        if (derived != t.mask) {
            std.debug.print("thotd {s}: derived flag mask 0x{X} is not the recorded 0x{X}\n", .{ t.name, derived, t.mask });
            return error.MaskMismatch;
        }

        // Lift through the CLI at the linked base (delta 0): a refusal fails the test.
        const va_hex = try std.fmt.allocPrint(gpa, "0x{X:0>8}", .{t.va});
        defer gpa.free(va_hex);
        const args = [_][]const u8{ game.path, "--function", va_hex, "--base", "0x00400000", "--out", out_path };
        var out_buf = std.Io.Writer.Allocating.init(gpa);
        defer out_buf.deinit();
        var err_buf = std.Io.Writer.Allocating.init(gpa);
        defer err_buf.deinit();
        const rc = lift.runWith(io, gpa, &out_buf.writer, &err_buf.writer, &args);
        if (rc != 0) {
            std.debug.print("thotd {s}: lift exited {d}: {s}", .{ t.name, rc, err_buf.written() });
            return error.LiftRefused;
        }
        var va_text: [8]u8 = undefined;
        const ll_path = try std.fmt.allocPrint(gpa, "{s}/sub_{s}.ll", .{ out_path, ir.va8(&va_text, t.va) });
        defer gpa.free(ll_path);

        const harness_tag = try std.fmt.allocPrint(gpa, "linked_{s}", .{t.tag});
        defer gpa.free(harness_tag);
        const harness = try corpus.buildHarness(gpa, io, scratch.dir, scratch.path, ll_path, &.{t.va}, harness_tag);
        defer gpa.free(harness);

        const vec = try corpus.vectorText(gpa, t.va, t.mask, t.constrain);
        defer gpa.free(vec);
        const lifted_tag = try std.fmt.allocPrint(gpa, "lifted_{s}", .{t.tag});
        defer gpa.free(lifted_tag);
        const native_tag = try std.fmt.allocPrint(gpa, "native_{s}", .{t.tag});
        defer gpa.free(native_tag);
        var lifted = try corpus.runTool(gpa, io, scratch.dir, harness, game.path, vec, lifted_tag);
        defer lifted.deinit(gpa);
        var native = try corpus.runTool(gpa, io, scratch.dir, oracle, game.path, vec, native_tag);
        defer native.deinit(gpa);

        try corpus.requireAgree(t.name, lifted, native);
        std.debug.print("thotd {s}: lifted matches the native CPU on {d} vectors (mask 0x{X})\n", .{ t.name, corpus.vectors_per_case, t.mask });
    }
}

/// The shifted-base target: 0x00426E68 reads its table through two absolute disp32 fields, which
/// are HIGHLOW sites in the game's `.reloc`. Its flag mask and constraint are the ones above.
const shifted = targets[0];

test "thotd: 0x00426E68 at shifted bases 0x10000000 and 0x20000000 matches the native CPU, and a skipped fixup differs" {
    const gpa = testing.allocator;
    const io = testing.io;
    const game = (try Game.load(gpa)) orelse return;
    defer game.deinit(gpa);
    const t = shifted;

    var scratch = try Scratch.create(gpa, io);
    defer scratch.destroy(gpa, io);
    const oracle = try corpus.buildOracle(gpa, io, scratch.path);
    defer gpa.free(oracle);

    // The native reference: the original game file at its linked base.
    const vec_linked = try corpus.vectorText(gpa, t.va, t.mask, t.constrain);
    defer gpa.free(vec_linked);
    var native_linked = try corpus.runTool(gpa, io, scratch.dir, oracle, game.path, vec_linked, "native_linked");
    defer native_linked.deinit(gpa);
    if (!native_linked.exited_ok) return error.NativeFailed;

    // The function's first HIGHLOW site: the negative control skips it.
    const sites = try relocs.highlowSites(gpa, game.bytes, game.layout);
    defer gpa.free(sites);
    const fn_lo = t.va - game.layout.image_base;
    var skip_index: ?usize = null;
    for (sites, 0..) |s, i| {
        if (s >= fn_lo and s < fn_lo + t.len) {
            skip_index = i;
            break;
        }
    }
    const skip_at = skip_index orelse {
        std.debug.print("thotd {s}: no HIGHLOW site inside the function\n", .{t.name});
        return error.NoSuchSite;
    };

    const bases = [_]u32{ 0x10000000, 0x20000000 };
    for (bases) |base| {
        const tag = try std.fmt.allocPrint(gpa, "shift_{x}", .{base});
        defer gpa.free(tag);
        const delta = base -% game.layout.image_base;
        const va = t.va +% delta;
        const out_name = try std.fmt.allocPrint(gpa, "out_{s}", .{tag});
        defer gpa.free(out_name);
        const out_path = try corpus.joinPath(gpa, scratch.path, out_name);
        defer gpa.free(out_path);

        // 1. The CLI lift at this base writes image.exe (rebased), the module and the manifest.
        const va_hex = try std.fmt.allocPrint(gpa, "0x{X:0>8}", .{t.va});
        defer gpa.free(va_hex);
        const base_hex = try std.fmt.allocPrint(gpa, "0x{X:0>8}", .{base});
        defer gpa.free(base_hex);
        const args = [_][]const u8{ game.path, "--function", va_hex, "--base", base_hex, "--out", out_path };
        var out_buf = std.Io.Writer.Allocating.init(gpa);
        defer out_buf.deinit();
        var err_buf = std.Io.Writer.Allocating.init(gpa);
        defer err_buf.deinit();
        const rc = lift.runWith(io, gpa, &out_buf.writer, &err_buf.writer, &args);
        if (rc != 0) {
            std.debug.print("thotd {s} at {x}: lift exited {d}: {s}", .{ t.name, base, rc, err_buf.written() });
            return error.LiftRefused;
        }

        // 2. The manifest records the linked and original bases and the delta.
        const man_name = try std.fmt.allocPrint(gpa, "{s}/manifest.txt", .{out_name});
        defer gpa.free(man_name);
        const man = try scratch.dir.readFileAlloc(io, man_name, gpa, .unlimited);
        defer gpa.free(man);
        const want_linked = try std.fmt.allocPrint(gpa, "linked_image_base=0x{x:0>8}\n", .{base});
        defer gpa.free(want_linked);
        const want_delta = try std.fmt.allocPrint(gpa, "delta=0x{x:0>8}\n", .{delta});
        defer gpa.free(want_delta);
        try testing.expect(std.mem.indexOf(u8, man, "original_image_base=0x00400000\n") != null);
        try testing.expect(std.mem.indexOf(u8, man, want_linked) != null);
        try testing.expect(std.mem.indexOf(u8, man, want_delta) != null);

        // 3. The lifted module against the native CPU, both on the rebased image at this base.
        var va_text: [8]u8 = undefined;
        const ll_path = try std.fmt.allocPrint(gpa, "{s}/sub_{s}.ll", .{ out_path, ir.va8(&va_text, va) });
        defer gpa.free(ll_path);
        const harness = try corpus.buildHarness(gpa, io, scratch.dir, scratch.path, ll_path, &.{va}, tag);
        defer gpa.free(harness);
        const image_b = try std.fmt.allocPrint(gpa, "{s}/image.exe", .{out_path});
        defer gpa.free(image_b);
        const vec_b = try corpus.vectorText(gpa, va, t.mask, t.constrain);
        defer gpa.free(vec_b);
        const lifted_tag = try std.fmt.allocPrint(gpa, "lifted_{s}", .{tag});
        defer gpa.free(lifted_tag);
        const native_tag = try std.fmt.allocPrint(gpa, "native_{s}", .{tag});
        defer gpa.free(native_tag);
        var lifted = try corpus.runTool(gpa, io, scratch.dir, harness, image_b, vec_b, lifted_tag);
        defer lifted.deinit(gpa);
        var native = try corpus.runTool(gpa, io, scratch.dir, oracle, image_b, vec_b, native_tag);
        defer native.deinit(gpa);
        const label = try std.fmt.allocPrint(gpa, "thotd {s} shifted {x}", .{ t.name, base });
        defer gpa.free(label);
        try corpus.requireAgree(label, lifted, native);

        // 4. The rebase leaves the native result alone: the rebased run equals the linked run.
        if (corpus.firstDiff(native.out, native_linked.out)) |d| {
            std.debug.print("thotd {s}: rebase to {x} changed the native result at line {d}\n", .{ t.name, base, d.line });
            return error.RebaseChangedResult;
        }

        // 5. Negative control: skip the function's first HIGHLOW site, lift and run that image. The
        // result must differ from the native run (a fault counts as a difference).
        const skipped = try rebase.rebaseOpts(gpa, game.bytes, game.layout, base, .{ .skip_site = skip_index.? });
        defer skipped.deinit(gpa);
        var skip_diag: pe32.Diag = .{};
        const skip_info = try pe32.identify(skipped.bytes, &skip_diag);
        const skip_layout = try pe32.readLayout(gpa, skipped.bytes, skip_info);
        defer skip_layout.deinit(gpa);
        const skip_ll = try corpus.liftModuleText(gpa, skipped.bytes, skip_layout, va);
        defer gpa.free(skip_ll);
        const skip_tag = try std.fmt.allocPrint(gpa, "skip_{x}", .{base});
        defer gpa.free(skip_tag);
        const skip_ll_name = try std.fmt.allocPrint(gpa, "{s}.ll", .{skip_tag});
        defer gpa.free(skip_ll_name);
        try scratch.dir.writeFile(io, .{ .sub_path = skip_ll_name, .data = skip_ll });
        const skip_ll_path = try corpus.joinPath(gpa, scratch.path, skip_ll_name);
        defer gpa.free(skip_ll_path);
        const skip_harness = try corpus.buildHarness(gpa, io, scratch.dir, scratch.path, skip_ll_path, &.{va}, skip_tag);
        defer gpa.free(skip_harness);
        const skip_image_name = try std.fmt.allocPrint(gpa, "{s}.exe", .{skip_tag});
        defer gpa.free(skip_image_name);
        try scratch.dir.writeFile(io, .{ .sub_path = skip_image_name, .data = skipped.bytes });
        const skip_image = try corpus.joinPath(gpa, scratch.path, skip_image_name);
        defer gpa.free(skip_image);
        var skip_run = try corpus.runTool(gpa, io, scratch.dir, skip_harness, skip_image, vec_b, skip_tag);
        defer skip_run.deinit(gpa);
        if (skip_run.signal) |sig| {
            if (sig != .SEGV) {
                std.debug.print("thotd {s} negative control {x}: the skipped run ended by {t}, not SEGV\n", .{ t.name, base, sig });
                return error.NegativeControlWrongSignal;
            }
            std.debug.print("thotd {s} negative control {x}: skipped site at RVA 0x{X:0>8}: the lifted run faults (SEGV)\n", .{ t.name, base, sites[skip_at] });
        } else if (!skip_run.exited_ok) {
            std.debug.print("thotd {s} negative control {x}: the skipped run exits nonzero\n", .{ t.name, base });
        } else if (corpus.firstDiff(skip_run.out, native.out)) |d| {
            std.debug.print("thotd {s} negative control {x}: differs at vector {d}\n  skipped: {s}\n  native:  {s}\n", .{ t.name, base, d.line - 1, d.a, d.b });
        } else {
            std.debug.print("thotd {s} negative control {x}: the skipped fixup did NOT change the result\n", .{ t.name, base });
            return error.NegativeControlPassed;
        }
        std.debug.print("thotd {s} at {x}: lifted matches the native CPU on the rebased image ({d} vectors); rebased native equals linked native\n", .{ t.name, base, corpus.vectors_per_case });
    }
}
