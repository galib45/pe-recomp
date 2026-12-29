const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const cfg_mod = @import("cfg.zig");
const profile = @import("profile_recomp32.zig");
const x86 = @import("x86.zig");
const x87 = @import("x87.zig");
const refusal = @import("refuse.zig");
const flags = @import("flags.zig");
const setjmp = @import("setjmp.zig");
const decode = @import("../x86/decode.zig");

/// Errors of emitting one function: a write failure, or a refusal already printed to `err` (its
/// VA and reason are in `Options.diag`). `Inconsistent` is an internal error and never expected.
pub const Error = std.Io.Writer.Error || std.mem.Allocator.Error || error{ Refused, Inconsistent };

/// The reason of a refused branch whose operand size this plan does not lower.
const reason_branch_opsize = "16-bit branch is not supported yet";

/// One trapped instruction of a function: its VA and the fixed reason (plan 06-03). A trap is a
/// terminator of its block; the emitter calls `pe_recomp_trap` there and then `unreachable`.
pub const Trap = struct {
    va: u32,
    reason: []const u8,
};

/// How one function is emitted. The default is function mode: a refusal is printed and returned,
/// and the module fails (Phase 4). Whole mode (`whole`) is set by the whole-program caller, which
/// turns a refusal into a trap (`traps`, read here for the reason of each trap block).
pub const Options = struct {
    whole: bool = false,
    /// `lift --all --trace-enter` (plan 06-06): one `recomp_trace_enter` call per function entry.
    trace_enter: bool = false,
    traps: []const Trap = &.{},
    /// Set when lowering refuses: the VA and fixed reason of the refused instruction (or of the
    /// branch). Read by the caller in whole mode.
    diag: refusal.Diag = .{},
};

/// Emit one recomp32 function from its CFG in function mode (LIFT-01, plan 04-04). See
/// `emitFunctionWith`.
pub fn emitFunction(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    g: *const cfg_mod.Cfg,
    tails: *std.ArrayList(u32),
    err: *std.Io.Writer,
) Error!void {
    var opts: Options = .{};
    return emitFunctionWith(gpa, w, g, tails, err, &opts);
}

/// Emit one recomp32 function from its CFG (LIFT-01, plan 04-04): the module-level trap constants
/// (whole mode), the header, the entry block, every block in ascending start VA, and the footer.
/// Each block ends with an explicit terminator: `br` to a leader for a fall-through or a jump,
/// `br i1` for a conditional branch, the exit contract for `ret`, the tail-call form for a tail
/// block, the dispatch for an indirect jump or a switch (plan 05), and `pe_recomp_trap` plus
/// `unreachable` for a trap block (plan 06-03). Every tail target and every direct callee is
/// appended to `tails` (the caller declares the external ones once per module).
pub fn emitFunctionWith(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    g: *const cfg_mod.Cfg,
    tails: *std.ArrayList(u32),
    err: *std.Io.Writer,
    opts: *Options,
) Error!void {
    var fbuf: [8]u8 = undefined;
    const fva = ir.va8(&fbuf, g.function_va);
    // Module-level constants come before the define. The entry kind reason first (whole mode), then
    // one reason per trap block in block order, numbered the same way emitBlock numbers them.
    if (opts.whole) {
        var name_buf: [32]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, ".trap.{s}.kind", .{fva}) catch unreachable;
        try w.cStringConst(name, flags.entry_kind_reason);
    }
    var n_traps: u32 = 0;
    for (g.blocks) |blk| switch (blk.term) {
        .trap => |t| {
            const reason = try reasonOf(opts, t);
            var name_buf: [32]u8 = undefined;
            const name = std.fmt.bufPrint(&name_buf, ".trap.{s}.{d}", .{ fva, n_traps }) catch unreachable;
            try w.cStringConst(name, reason);
            n_traps += 1;
        },
        else => {},
    };

    try w.line("; function 0x{X:0>8}", .{g.function_va});
    try profile.emitFunctionHeader(w, g.function_va);
    w.x87_cc = for (g.blocks) |*blk| {
        const has = for (blk.insns) |*d| {
            if (x87.formOf(d.raw[0..d.raw_len])) |x| if (x87.isCompare(x.form)) break true;
        } else false;
        if (has) break true;
    } else false;
    w.sj.begin(g);
    try profile.emitEntry(w, g.function_va, opts.whole, opts.trace_enter);
    var k: u32 = 0;
    for (g.blocks) |blk| {
        try profile.emitBlockLabel(w, blk.start);
        if (blk.tail) {
            try profile.emitTail(w, blk.start);
            try tails.append(gpa, blk.start);
            continue;
        }
        for (blk.insns) |*d| {
            if (x86.isDirectCall(&d.insn)) try tails.append(gpa, d.insn.branch_target);
        }
        try emitBlock(w, &blk, g.function_va, err, opts, &k);
    }
    try profile.emitFunctionFooter(w);
}

/// The fixed reason of the trap at `va`, from the caller's list.
fn reasonOf(opts: *const Options, va: u32) Error![]const u8 {
    for (opts.traps) |t| {
        if (t.va == va) return t.reason;
    }
    return error.Inconsistent;
}

/// One trap block's terminator: the call that logs the VA and reason, then `unreachable`, because the
/// call never returns. `k` is the trap's number in this function (its constant is `@.trap.<VA8>.<k>`).
fn emitTrap(w: *ir.Writer, trap_va: u32, func_va: u32, k: u32) !void {
    var fbuf: [8]u8 = undefined;
    try w.line("  call void @pe_recomp_trap(i32 {d}, ptr @.trap.{s}.{d})", .{
        @as(i32, @bitCast(trap_va)), ir.va8(&fbuf, func_va), k,
    });
    try w.line("  unreachable", .{});
}

/// A trap-stub (plan 06-04): a whole-program function that cannot be built at all, so its body is only
/// the entry trap and `unreachable`. The reason constant is module-level and written before the define,
/// like a trap block's, and it is numbered 0 because a stub has no other trap.
pub fn emitTrapStub(w: *ir.Writer, function_va: u32, reason: []const u8) !void {
    var fbuf: [8]u8 = undefined;
    const fva = ir.va8(&fbuf, function_va);
    var name_buf: [32]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, ".trap.{s}.0", .{fva}) catch unreachable;
    try w.cStringConst(name, reason);
    try w.line("; function 0x{X:0>8}", .{function_va});
    try profile.emitFunctionHeader(w, function_va);
    try w.line("entry:", .{});
    try emitTrap(w, function_va, function_va, 0);
    try profile.emitFunctionFooter(w);
}

/// One normal block: its instructions, then its terminator. A `ret` ends the block by the exit
/// contract (the caller's `lowerInsn` reports it); a jump, a conditional branch, an indirect jump
/// or a switch is the last instruction; a trap block ends with the trap call; any other block ends
/// with a `br` to its fall-through.
fn emitBlock(w: *ir.Writer, blk: *const cfg_mod.Block, func_va: u32, err: *std.Io.Writer, opts: *Options, k: *u32) Error!void {
    var ended = false;
    const term = std.meta.activeTag(blk.term);
    for (blk.insns, 0..) |*d, i| {
        const is_last = i + 1 == blk.insns.len;
        const bytes = d.raw[0..d.raw_len];
        if (is_last and term == .jmp) {
            try checkBranch(d, bytes, err, &opts.diag);
            try x86.noteInsn(w, d.va, &d.insn);
            if (blk.term.jmp <= d.va) try profile.emitBackEdge(w);
            try branchTo(w, blk.term.jmp);
            ended = true;
            continue;
        }
        if (is_last and term == .cond) {
            try checkBranch(d, bytes, err, &opts.diag);
            try x86.noteInsn(w, d.va, &d.insn);
            const c = try x86.lowerBranchCond(w, d.va, &d.insn, err, &opts.diag);
            try emitCondBranch(w, c, blk.term.cond.taken, blk.term.cond.fall, d.va);
            ended = true;
            continue;
        }
        if (is_last and term == .indirect) {
            try checkBranch(d, bytes, err, &opts.diag);
            try x86.noteInsn(w, d.va, &d.insn);
            const t = try x86.indirectJumpTarget(w, d.va, &d.insn, err, &opts.diag);
            try profile.emitIndirectTail(w, t);
            ended = true;
            continue;
        }
        if (is_last and term == .table) {
            try checkBranch(d, bytes, err, &opts.diag);
            try x86.noteInsn(w, d.va, &d.insn);
            try x86.lowerSwitch(w, d.va, &d.insn, blk.term.table, err, &opts.diag);
            ended = true;
            continue;
        }
        if (w.sj.isSite(d)) {
            try checkBranch(d, bytes, err, &opts.diag);
            try x86.noteInsn(w, d.va, &d.insn);
            try setjmp.emitSite(w, func_va, d.insn.branch_target, d.va +% d.len());
            continue;
        }
        const step = try x86.lowerInsn(w, d.va, func_va, bytes, &d.insn, err, &opts.diag);
        if (step == .ret) {
            try profile.emitExit(w);
            ended = true;
        }
    }
    if (term == .trap) {
        try emitTrap(w, blk.term.trap, func_va, k.*);
        k.* += 1;
        ended = true;
    }
    if (!ended) switch (blk.term) {
        .fall => |next| try branchTo(w, next),
        // A ret block always ends at its ret instruction, so reaching here with .ret is a bug.
        .ret, .jmp, .cond, .indirect, .table, .trap => return refuse(err, blk.start, "block has no terminator"),
    };
}

/// A conditional branch on `c`. When the taken edge goes backwards it counts the back edge first,
/// on the taken path only; a forward edge is a plain `br i1`.
fn emitCondBranch(w: *ir.Writer, c: ir.Val, taken: u32, fall: u32, src: u32) !void {
    var t_buf: [8]u8 = undefined;
    var f_buf: [8]u8 = undefined;
    if (taken <= src) {
        const bk = w.tmp();
        try w.line("  br i1 {f}, label %bk{d}, label %b_{s}", .{ c, bk, ir.va8(&f_buf, fall) });
        try w.line("bk{d}:", .{bk});
        try profile.emitBackEdge(w);
        try branchTo(w, taken);
        return;
    }
    try w.line("  br i1 {f}, label %b_{s}, label %b_{s}", .{
        c,
        ir.va8(&t_buf, taken),
        ir.va8(&f_buf, fall),
    });
}

/// Refuse with a fixed reason; nothing else is written.
fn refuse(err: *std.Io.Writer, va: u32, reason: []const u8) Error {
    err.print("lift: 0x{x:0>8}: {s}\n", .{ va, reason }) catch {};
    return error.Refused;
}

/// A branch whose prefixes or operand size this plan does not lower is refused by name. The refusal
/// is recorded in `diag` for the caller.
fn checkBranch(d: *const cfg_mod.Decoded, bytes: []const u8, err: *std.Io.Writer, diag: *refusal.Diag) Error!void {
    if (refusal.check(&d.insn, bytes)) |why| {
        diag.* = .{ .va = d.va, .reason = why };
        err.print("lift: 0x{x:0>8}: unsupported {s}: {s}\n", .{ d.va, decode.mnemonic(&d.insn), why }) catch {};
        return error.Refused;
    }
    if (x86.scanPrefixes(bytes).opsize16) {
        diag.* = .{ .va = d.va, .reason = reason_branch_opsize };
        err.print("lift: 0x{x:0>8}: unsupported {s}: {s}\n", .{ d.va, decode.mnemonic(&d.insn), reason_branch_opsize }) catch {};
        return error.Refused;
    }
}

fn branchTo(w: *ir.Writer, target: u32) !void {
    var buf: [8]u8 = undefined;
    try w.line("  br label %b_{s}", .{ir.va8(&buf, target)});
}

test "emit: a jmp to a leader writes an explicit br, and the tail block publishes and musttails" {
    const gpa = testing.allocator;
    // Hand-built CFG: block 0x1000 jumps to 0x1008, which is a tail to another start.
    var insn: decode.Insn = std.mem.zeroes(decode.Insn);
    insn.length = 5;
    insn.has_branch_target = 1;
    insn.branch_target = 0x1008;
    @memcpy(insn.mnemonic[0..3], "jmp");
    const insns = try gpa.alloc(cfg_mod.Decoded, 1);
    insns[0] = .{ .va = 0x1000, .raw = @splat(0), .raw_len = 5, .insn = insn };
    insns[0].raw[0] = 0xE9;
    const blocks = try gpa.alloc(cfg_mod.Block, 2);
    blocks[0] = .{ .start = 0x1000, .tail = false, .insns = insns, .term = .{ .jmp = 0x1008 } };
    blocks[1] = .{ .start = 0x1008, .tail = true, .insns = &.{}, .term = .ret };
    var g: cfg_mod.Cfg = .{ .function_va = 0x1000, .blocks = blocks, .jump_tails = 1, .fall_tails = 0 };
    defer {
        gpa.free(insns);
        gpa.free(blocks);
    }

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var tails: std.ArrayList(u32) = .empty;
    defer tails.deinit(gpa);
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try emitFunction(gpa, &w, &g, &tails, &errw.writer);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "  br label %b_00001008\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "musttail call void @sub_00001008()\n  ret void\n") != null);
    try testing.expectEqual(@as(usize, 1), tails.items.len);
    try testing.expectEqual(@as(u32, 0x1008), tails.items[0]);
}

test "emit: a backward jmp counts a back edge before its br" {
    const gpa = testing.allocator;
    // 0x1000: nop; 0x1001: jmp 0x1000 (back edge to the same block).
    var insn: decode.Insn = std.mem.zeroes(decode.Insn);
    insn.length = 2;
    insn.has_branch_target = 1;
    insn.branch_target = 0x1000;
    @memcpy(insn.mnemonic[0..3], "jmp");
    const insns = try gpa.alloc(cfg_mod.Decoded, 2);
    defer gpa.free(insns);
    var nop: decode.Insn = std.mem.zeroes(decode.Insn);
    nop.length = 1;
    @memcpy(nop.mnemonic[0..3], "nop");
    insns[0] = .{ .va = 0x1000, .raw = @splat(0), .raw_len = 1, .insn = nop };
    insns[0].raw[0] = 0x90;
    insns[1] = .{ .va = 0x1001, .raw = @splat(0), .raw_len = 2, .insn = insn };
    insns[1].raw[0] = 0xEB;
    insns[1].raw[1] = 0xFD;
    const blocks = try gpa.alloc(cfg_mod.Block, 1);
    defer gpa.free(blocks);
    blocks[0] = .{ .start = 0x1000, .tail = false, .insns = insns, .term = .{ .jmp = 0x1000 } };
    var g: cfg_mod.Cfg = .{ .function_va = 0x1000, .blocks = blocks, .jump_tails = 0, .fall_tails = 0 };

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var tails: std.ArrayList(u32) = .empty;
    defer tails.deinit(gpa);
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try emitFunction(gpa, &w, &g, &tails, &errw.writer);
    const t = w.text();
    const be = std.mem.indexOf(u8, t, "store i32 %t") orelse return error.TestUnexpectedResult;
    const count = std.mem.indexOf(u8, t, "ptr @g_backedges, align 4") orelse return error.TestUnexpectedResult;
    const br = std.mem.indexOf(u8, t, "  br label %b_00001000\n") orelse return error.TestUnexpectedResult;
    try testing.expect(be < count and count < br);
}
