//! Env-gated tests on the user's own thotd.exe (PE_RECOMP_GAME). The game file is read only. Every
//! file derived from it goes into a scratch directory the test creates under the system temporary
//! directory and removes at the end; nothing is written into the repository tree.
//!
//! Without PE_RECOMP_GAME each test prints `skipped: PE_RECOMP_GAME not set` and passes. With the
//! variable set to a file that cannot be read, the test fails.

const std = @import("std");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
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
