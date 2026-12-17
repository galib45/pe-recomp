const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const cfg_mod = @import("cfg.zig");
const profile = @import("profile_recomp32.zig");
const x86 = @import("x86.zig");
const decode = @import("../x86/decode.zig");

/// Errors of emitting one function: a write failure, or a refusal already printed to `err`.
pub const Error = std.Io.Writer.Error || std.mem.Allocator.Error || error{Refused};

/// Emit one recomp32 function from its CFG (LIFT-01, plan 04-04): the header, the entry block,
/// every block in ascending start VA, and the footer. Each block ends with an explicit terminator:
/// `br` to a leader for a fall-through or a jump, `br i1` for a conditional branch, the exit
/// contract for `ret`, and the tail-call form for a tail block. Every tail target is appended to
/// `tails` (the caller declares the external ones once per module).
pub fn emitFunction(
    gpa: std.mem.Allocator,
    w: *ir.Writer,
    g: *const cfg_mod.Cfg,
    tails: *std.ArrayList(u32),
    err: *std.Io.Writer,
) Error!void {
    try w.line("; function 0x{X:0>8}", .{g.function_va});
    try profile.emitFunctionHeader(w, g.function_va);
    try profile.emitEntry(w, g.function_va);
    for (g.blocks) |blk| {
        try profile.emitBlockLabel(w, blk.start);
        if (blk.tail) {
            try profile.emitTail(w, blk.start);
            try tails.append(gpa, blk.start);
            continue;
        }
        try emitBlock(w, &blk, err);
    }
    try profile.emitFunctionFooter(w);
}

/// One normal block: its instructions, then its terminator. A `ret` ends the block by the exit
/// contract (the caller's `lowerInsn` reports it); a jump or conditional branch is the last
/// instruction and becomes a `br`; any other block ends with a `br` to its fall-through leader.
fn emitBlock(w: *ir.Writer, blk: *const cfg_mod.Block, err: *std.Io.Writer) Error!void {
    var ended = false;
    for (blk.insns, 0..) |*d, i| {
        const is_last = i + 1 == blk.insns.len;
        const bytes = d.raw[0..d.raw_len];
        if (is_last and std.meta.activeTag(blk.term) == .jmp) {
            try checkBranch(d, bytes, err);
            try x86.noteInsn(w, d.va, &d.insn);
            try branchTo(w, blk.term.jmp);
            ended = true;
            continue;
        }
        if (is_last and std.meta.activeTag(blk.term) == .cond) {
            try checkBranch(d, bytes, err);
            try x86.noteInsn(w, d.va, &d.insn);
            const c = try x86.lowerBranchCond(w, d.va, &d.insn, err);
            var t_buf: [8]u8 = undefined;
            var f_buf: [8]u8 = undefined;
            const cond = blk.term.cond;
            try w.line("  br i1 {f}, label %b_{s}, label %b_{s}", .{
                c,
                ir.va8(&t_buf, cond.taken),
                ir.va8(&f_buf, cond.fall),
            });
            ended = true;
            continue;
        }
        const step = try x86.lowerInsn(w, d.va, bytes, &d.insn, err);
        if (step == .ret) {
            try profile.emitExit(w);
            ended = true;
        }
    }
    if (!ended) switch (blk.term) {
        .fall => |next| try branchTo(w, next),
        // A ret block always ends at its ret instruction, so reaching here with .ret is a bug.
        .ret, .jmp, .cond => return refuse(err, blk.start, "block has no terminator"),
    };
}

/// Refuse with a fixed reason; nothing else is written.
fn refuse(err: *std.Io.Writer, va: u32, reason: []const u8) Error {
    err.print("lift: 0x{x:0>8}: {s}\n", .{ va, reason }) catch {};
    return error.Refused;
}

/// A branch whose prefixes or operand size this plan does not lower is refused by name.
fn checkBranch(d: *const cfg_mod.Decoded, bytes: []const u8, err: *std.Io.Writer) Error!void {
    const pre = x86.scanPrefixes(bytes);
    if (pre.problem) |why| {
        err.print("lift: 0x{x:0>8}: unsupported {s}: {s}\n", .{ d.va, decode.mnemonic(&d.insn), why }) catch {};
        return error.Refused;
    }
    if (pre.opsize16) {
        err.print("lift: 0x{x:0>8}: unsupported {s}: 16-bit branch is not supported yet\n", .{ d.va, decode.mnemonic(&d.insn) }) catch {};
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
