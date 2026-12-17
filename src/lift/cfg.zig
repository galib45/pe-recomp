const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");
const config = @import("../config/config.zig");
const x86 = @import("x86.zig");

/// Most instructions decoded for one function (T-04-11). Past this the lift stops with TooLarge.
pub const max_instructions: u32 = 65536;

pub const Error = error{
    /// More than `limit` instructions are reachable from the function start.
    TooLarge,
    /// A jump, or a fall-through, leaves the code section and does not reach a function start.
    JumpOutside,
    /// An instruction in the reachable set does not decode.
    Undecodable,
    /// An indirect jump: a table or register target, which is plan 05's work.
    IndirectBranch,
    /// A reachable instruction or branch target lies in a config skip range.
    SkippedBytes,
    /// Internal: a successor VA the walk expected to be decoded was not. Never expected.
    Inconsistent,
    OutOfMemory,
};

/// The VA of the refusal and a fixed reason. Filled by `build` before it returns an error.
pub const Diag = struct {
    va: u32 = 0,
    reason: []const u8 = "",
};

/// One decoded instruction: its VA, its own bytes (at most 15) and the decoder's result.
pub const Decoded = struct {
    va: u32,
    raw: [15]u8,
    raw_len: u8,
    insn: decode.Insn,

    pub fn len(self: Decoded) u32 {
        return self.insn.length;
    }
};

/// How a block ends. `ret` is the function's exit (emitted by the caller). `jmp` and `cond` name
/// leader VAs. A leader that is another function's start is a tail block (see `Block.tail`).
pub const Term = union(enum) {
    ret,
    jmp: u32,
    cond: struct { taken: u32, fall: u32 },
    fall: u32,
};

/// A basic block. A normal block holds one or more instructions and ends with `term`. A tail
/// block holds no instructions: it is another function's start, reached from this function, so
/// the block only publishes state and tail-calls it.
pub const Block = struct {
    start: u32,
    tail: bool,
    insns: []Decoded,
    term: Term,
};

/// The per-function graph: blocks sorted by start VA, and the counts the summary reports.
pub const Cfg = struct {
    function_va: u32,
    blocks: []Block,
    /// Edges into a function start, from a jump or a conditional branch (not a fall-through).
    jump_tails: u32,
    /// Fall-through edges into a function start (research A2: lowered as a tail call).
    fall_tails: u32,

    pub fn deinit(self: *Cfg, gpa: std.mem.Allocator) void {
        for (self.blocks) |b| gpa.free(b.insns);
        gpa.free(self.blocks);
    }
};

pub const Options = struct {
    /// Code bytes of the executable section, starting at `code_va`.
    code: []const u8,
    code_va: u32,
    function_va: u32,
    /// Every known function start (from `analyze`). A branch to one of these is a tail call.
    starts: []const u32,
    skip: []const config.Range = &.{},
    limit: u32 = max_instructions,
};

/// What an instruction does to control flow, for this plan's forms.
const Kind = enum { plain, ret, jmp, cond, indirect };

fn classify(insn: *const decode.Insn) Kind {
    const mnem = decode.mnemonic(insn);
    const has_target = insn.has_branch_target != 0;
    if (std.mem.eql(u8, mnem, "ret")) return .ret;
    if (std.mem.eql(u8, mnem, "jmp")) return if (has_target) .jmp else .indirect;
    if (x86.isCondBranch(mnem)) return if (has_target) .cond else .indirect;
    return .plain;
}

const Build = struct {
    gpa: std.mem.Allocator,
    opts: Options,
    diag: *Diag,
    /// Decoded instructions keyed by VA. Each VA has at most one decoding.
    map: std.AutoHashMap(u32, Decoded),
    /// VAs still to decode, pushed by branch targets and fall-throughs.
    work: std.ArrayList(u32),
    starts: std.AutoHashMap(u32, void),

    fn inCode(self: *Build, va: u32) bool {
        if (va < self.opts.code_va) return false;
        return @as(u64, va - self.opts.code_va) < self.opts.code.len;
    }

    fn isStart(self: *Build, va: u32) bool {
        return self.starts.contains(va) and va != self.opts.function_va;
    }

    fn skipped(self: *Build, va: u32) bool {
        for (self.opts.skip) |r| {
            if (va >= r.start and va < r.end) return true;
        }
        return false;
    }

    fn refuse(self: *Build, va: u32, reason: []const u8, err: Error) Error {
        self.diag.* = .{ .va = va, .reason = reason };
        return err;
    }

    /// Queue a branch target. A function start is a tail, decoded by nobody. Anything else must
    /// lie in the code section.
    fn enqueue(self: *Build, target: u32, from: u32) Error!void {
        if (self.isStart(target)) return;
        if (!self.inCode(target)) return self.refuse(from, "jump target outside the code section", error.JumpOutside);
        if (self.skipped(target)) return self.refuse(target, "branch into excluded bytes", error.SkippedBytes);
        if (!self.map.contains(target)) try self.work.append(self.gpa, target);
    }

    /// Decode from `start` until a terminator, a decoded VA, or a function start.
    fn run(self: *Build, start: u32) Error!void {
        var cur = start;
        while (true) {
            if (self.map.contains(cur)) return;
            if (self.isStart(cur)) return;
            if (!self.inCode(cur)) return self.refuse(cur, "fall-through leaves the code section", error.JumpOutside);
            if (self.skipped(cur)) return self.refuse(cur, "instruction in excluded bytes", error.SkippedBytes);
            if (self.map.count() >= self.opts.limit) {
                self.diag.* = .{ .va = self.opts.function_va, .reason = "instruction bound reached" };
                return error.TooLarge;
            }
            const off: usize = cur - self.opts.code_va;
            const res = decode.decodeOne(self.opts.code[off..], cur);
            if (!res.ok) return self.refuse(cur, "undecodable", error.Undecodable);
            const insn = res.insn;
            const n: usize = insn.length;
            var d: Decoded = .{ .va = cur, .raw = @splat(0), .raw_len = @intCast(n), .insn = insn };
            @memcpy(d.raw[0..n], self.opts.code[off .. off + n]);
            try self.map.put(cur, d);
            switch (classify(&insn)) {
                .plain => cur +%= @intCast(n),
                .ret => return,
                .jmp => {
                    try self.enqueue(insn.branch_target, cur);
                    return;
                },
                .cond => {
                    try self.enqueue(insn.branch_target, cur);
                    try self.enqueue(cur +% @as(u32, @intCast(n)), cur);
                    return;
                },
                .indirect => return self.refuse(cur, "indirect jump (Phase 4 plan 05)", error.IndirectBranch),
            }
        }
    }
};

/// Build the per-function CFG from `opts.function_va` by recursive descent over the code bytes.
/// Branch targets and fall-throughs that reach a function start become tail blocks; a target
/// outside the code section is refused. Every decision is by VA, so the output does not depend on
/// hash-map order: blocks are returned sorted by start VA. On error, `diag` names the VA.
pub fn build(gpa: std.mem.Allocator, opts: Options, diag: *Diag) Error!Cfg {
    var b: Build = .{
        .gpa = gpa,
        .opts = opts,
        .diag = diag,
        .map = std.AutoHashMap(u32, Decoded).init(gpa),
        .work = .empty,
        .starts = std.AutoHashMap(u32, void).init(gpa),
    };
    defer b.map.deinit();
    defer b.work.deinit(gpa);
    defer b.starts.deinit();
    for (opts.starts) |s| try b.starts.put(s, {});

    // The function start is never a tail for this function: `enqueue` queues it as an ordinary target.
    try b.enqueue(opts.function_va, opts.function_va);
    while (b.work.pop()) |va| try b.run(va);

    // Incoming edges per VA. `total` counts every edge; `plain` counts fall-throughs from a
    // non-terminator. A VA with exactly one incoming edge, which is plain, is not a leader.
    var total = std.AutoHashMap(u32, u32).init(gpa);
    defer total.deinit();
    var plain = std.AutoHashMap(u32, u32).init(gpa);
    defer plain.deinit();
    var jump_tails: u32 = 0;
    var fall_tails: u32 = 0;
    var it = b.map.valueIterator();
    while (it.next()) |d| {
        const n: u32 = d.len();
        const next = d.va +% n;
        switch (classify(&d.insn)) {
            .plain => {
                try bump(&total, next);
                try bump(&plain, next);
                if (b.isStart(next)) fall_tails += 1;
            },
            .ret => {},
            .jmp => {
                try bump(&total, d.insn.branch_target);
                if (b.isStart(d.insn.branch_target)) jump_tails += 1;
            },
            .cond => {
                try bump(&total, d.insn.branch_target);
                try bump(&total, next);
                if (b.isStart(d.insn.branch_target)) jump_tails += 1;
                // The not-taken edge of a conditional branch is a fall-through into the next instruction.
                if (b.isStart(next)) fall_tails += 1;
            },
            .indirect => unreachable, // refused while decoding
        }
    }

    // Leaders: the function start, every VA with other than one plain incoming edge, and every
    // tail. A tail is another function's start reached from this function.
    var leaders = std.AutoHashMap(u32, void).init(gpa);
    defer leaders.deinit();
    try leaders.put(opts.function_va, {});
    var tk = total.keyIterator();
    while (tk.next()) |vp| {
        const v = vp.*;
        if (b.isStart(v)) {
            try leaders.put(v, {});
            continue;
        }
        const t = total.get(v) orelse 0;
        const p = plain.get(v) orelse 0;
        if (t != 1 or p != 1) try leaders.put(v, {});
    }

    var blocks: std.ArrayList(Block) = .empty;
    errdefer {
        for (blocks.items) |blk| gpa.free(blk.insns);
        blocks.deinit(gpa);
    }
    var lk = leaders.keyIterator();
    while (lk.next()) |vp| {
        const v = vp.*;
        if (b.isStart(v)) {
            try blocks.append(gpa, .{ .start = v, .tail = true, .insns = &.{}, .term = .ret });
            continue;
        }
        try blocks.append(gpa, try walk(&b, &leaders, v));
    }
    std.mem.sort(Block, blocks.items, {}, lessByStart);

    return .{
        .function_va = opts.function_va,
        .blocks = try blocks.toOwnedSlice(gpa),
        .jump_tails = jump_tails,
        .fall_tails = fall_tails,
    };
}

/// One block from leader `leader`: follow fall-throughs until a terminator or the next leader.
fn walk(b: *Build, leaders: *std.AutoHashMap(u32, void), leader: u32) Error!Block {
    var list: std.ArrayList(Decoded) = .empty;
    errdefer list.deinit(b.gpa);
    var cur = leader;
    while (true) {
        const d = b.map.get(cur) orelse return error.Inconsistent;
        try list.append(b.gpa, d);
        const n: u32 = d.len();
        const next = cur +% n;
        switch (classify(&d.insn)) {
            .ret => return finish(b, list, leader, .ret),
            .jmp => return finish(b, list, leader, .{ .jmp = d.insn.branch_target }),
            .cond => return finish(b, list, leader, .{ .cond = .{ .taken = d.insn.branch_target, .fall = next } }),
            .plain => {
                if (leaders.contains(next) or b.isStart(next)) return finish(b, list, leader, .{ .fall = next });
                cur = next;
            },
            .indirect => unreachable,
        }
    }
}

fn finish(b: *Build, list: std.ArrayList(Decoded), leader: u32, term: Term) Error!Block {
    var l = list;
    return .{ .start = leader, .tail = false, .insns = try l.toOwnedSlice(b.gpa), .term = term };
}

fn bump(map: *std.AutoHashMap(u32, u32), va: u32) !void {
    const gop = try map.getOrPut(va);
    if (!gop.found_existing) gop.value_ptr.* = 0;
    gop.value_ptr.* += 1;
}

fn lessByStart(_: void, a: Block, bb: Block) bool {
    return a.start < bb.start;
}

// ---- tests (synthetic bytes only; no game data) ----

fn testStarts(gpa: std.mem.Allocator, starts: []const u32, code: []const u8, code_va: u32, fn_va: u32) !Cfg {
    var diag: Diag = .{};
    return build(gpa, .{ .code = code, .code_va = code_va, .function_va = fn_va, .starts = starts }, &diag) catch |e| {
        std.debug.print("cfg test: {s} at 0x{x:0>8}: {s}\n", .{ @errorName(e), diag.va, diag.reason });
        return e;
    };
}

test "cfg diamond: cmp, jg to one arm, the other arm jumps to a join with ret" {
    const gpa = testing.allocator;
    // 0: cmp eax, ecx; 2: jg 8; 4: mov dl, 1; 6: jmp 10; 8: mov dl, 2; 10: ret
    const code = [_]u8{ 0x39, 0xC8, 0x7F, 0x04, 0xB2, 0x01, 0xEB, 0x02, 0xB2, 0x02, 0xC3 };
    var cfg = try testStarts(gpa, &.{0x1000}, &code, 0x1000, 0x1000);
    defer cfg.deinit(gpa);
    try testing.expectEqual(@as(usize, 4), cfg.blocks.len);
    try testing.expectEqual(@as(u32, 0x1000), cfg.blocks[0].start);
    try testing.expectEqual(@as(usize, 2), cfg.blocks[0].insns.len);
    try testing.expectEqual(@as(u32, 0x1008), cfg.blocks[0].term.cond.taken);
    try testing.expectEqual(@as(u32, 0x1004), cfg.blocks[0].term.cond.fall);
    try testing.expectEqual(@as(u32, 0x100A), cfg.blocks[1].term.jmp);
    try testing.expectEqual(@as(u32, 0x100A), cfg.blocks[2].term.fall);
    try testing.expect(std.meta.activeTag(cfg.blocks[3].term) == .ret);
    try testing.expectEqual(@as(u32, 0), cfg.jump_tails + cfg.fall_tails);
}

test "cfg loop: a backward jcc to the body start is an in-function leader" {
    const gpa = testing.allocator;
    // 0: add eax, ecx (01 C8); 2: dec ecx (49); 3: jnz 0 (75 FB); 5: ret
    const code = [_]u8{ 0x01, 0xC8, 0x49, 0x75, 0xFB, 0xC3 };
    var cfg = try testStarts(gpa, &.{0x1000}, &code, 0x1000, 0x1000);
    defer cfg.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), cfg.blocks.len);
    try testing.expectEqual(@as(u32, 0x1000), cfg.blocks[0].start);
    try testing.expectEqual(@as(u32, 0x1000), cfg.blocks[0].term.cond.taken);
    try testing.expectEqual(@as(u32, 0x1005), cfg.blocks[0].term.cond.fall);
    try testing.expect(std.meta.activeTag(cfg.blocks[1].term) == .ret);
}

test "cfg tail jmp: a jump to a second function start is a tail block, not decoded" {
    const gpa = testing.allocator;
    // 0x1000: jmp 0x1010 (E9 0B 00 00 00); the function at 0x1010 is 'ret'.
    var code: [0x11]u8 = @splat(0xC3);
    code[0] = 0xE9;
    code[1] = 0x0B;
    code[2] = 0;
    code[3] = 0;
    code[4] = 0;
    var cfg = try testStarts(gpa, &.{ 0x1000, 0x1010 }, &code, 0x1000, 0x1000);
    defer cfg.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), cfg.blocks.len);
    try testing.expectEqual(@as(u32, 0x1010), cfg.blocks[0].term.jmp);
    try testing.expect(cfg.blocks[1].tail);
    try testing.expectEqual(@as(u32, 0x1010), cfg.blocks[1].start);
    try testing.expectEqual(@as(u32, 1), cfg.jump_tails);
    try testing.expectEqual(@as(u32, 0), cfg.fall_tails);
}

test "cfg fall-through tail: a fall-through into a function start is counted and tail-called" {
    const gpa = testing.allocator;
    // 0x1000: inc eax (40) falls into the function at 0x1001.
    const code = [_]u8{ 0x40, 0xC3 };
    var cfg = try testStarts(gpa, &.{ 0x1000, 0x1001 }, &code, 0x1000, 0x1000);
    defer cfg.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), cfg.blocks.len);
    try testing.expectEqual(@as(u32, 0x1001), cfg.blocks[0].term.fall);
    try testing.expect(cfg.blocks[1].tail);
    try testing.expectEqual(@as(u32, 1), cfg.fall_tails);
}

test "cfg refuses a jump outside the code section, naming the VA" {
    const gpa = testing.allocator;
    // E9 00 10 00 00 at 0x1000 jumps to 0x2005, which is outside the 5-byte code section.
    const code = [_]u8{ 0xE9, 0x00, 0x10, 0x00, 0x00 };
    var diag: Diag = .{};
    try testing.expectError(error.JumpOutside, build(gpa, .{ .code = &code, .code_va = 0x1000, .function_va = 0x1000, .starts = &.{0x1000} }, &diag));
    try testing.expectEqual(@as(u32, 0x1000), diag.va);
}

test "cfg bound: more instructions than the limit is TooLarge" {
    const gpa = testing.allocator;
    // Three nops then ret, with a limit of 2 decoded instructions.
    const code = [_]u8{ 0x90, 0x90, 0x90, 0xC3 };
    var diag: Diag = .{};
    try testing.expectError(error.TooLarge, build(gpa, .{ .code = &code, .code_va = 0x1000, .function_va = 0x1000, .starts = &.{0x1000}, .limit = 2 }, &diag));
}

test "cfg refuses an indirect jump, naming plan 05" {
    const gpa = testing.allocator;
    // FF E0 = jmp eax.
    const code = [_]u8{ 0xFF, 0xE0 };
    var diag: Diag = .{};
    try testing.expectError(error.IndirectBranch, build(gpa, .{ .code = &code, .code_va = 0x1000, .function_va = 0x1000, .starts = &.{0x1000} }, &diag));
    try testing.expect(std.mem.indexOf(u8, diag.reason, "plan 05") != null);
}
