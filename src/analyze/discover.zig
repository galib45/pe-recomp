//! Function discovery over one executable code range (Phase 3, ANL-01).
//!
//! Plan 03-01 starts from the entry point and follows direct calls (D-01 entry and
//! call clues) and rejects call and jump targets outside the code (D-02). The
//! clues seed, data_ptr and thunk exist in `Clue` so later plans do not change the
//! type; this module does not produce them yet.

const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");

/// Why a function start exists. Declaration order is the precedence order:
/// a lower rank wins (see `clueRank`).
pub const Clue = enum { entry, seed, data_ptr, thunk, call };

pub fn clueName(c: Clue) []const u8 {
    return switch (c) {
        .entry => "entry",
        .seed => "seed",
        .data_ptr => "data_ptr",
        .thunk => "thunk",
        .call => "call",
    };
}

/// Position in the precedence order: entry 0, seed 1, data_ptr 2, thunk 3, call 4.
pub fn clueRank(c: Clue) u8 {
    return @intFromEnum(c);
}

pub const Function = struct {
    va: u32,
    /// Exclusive end of the largest decoded block of this function. Equals `va`
    /// when no instruction was decoded for it.
    end: u32,
    clue: Clue,

    pub fn size(self: Function) u32 {
        return self.end - self.va;
    }
};

pub const Rejection = struct {
    /// Target address that was rejected.
    va: u32,
    /// Address of the instruction that named the target.
    from: u32,
    reason: []const u8,
};

pub const Analysis = struct {
    /// Sorted by VA.
    functions: []Function,
    /// Sorted by (from, va).
    rejections: []Rejection,
    undecodable: u32,
    /// Indirect call and jump sites seen so far (all of them; plan 04 splits them).
    indirect_pending: u32,

    pub fn deinit(self: Analysis, gpa: std.mem.Allocator) void {
        gpa.free(self.functions);
        gpa.free(self.rejections);
    }
};

pub const reason_call_outside = "call target outside .text";
pub const reason_jump_outside = "jump target outside .text";

const Record = struct { clue: Clue, end: u32 };

fn lessU32(_: void, a: u32, b: u32) std.math.Order {
    return std.math.order(a, b);
}

const Pending = std.PriorityQueue(u32, void, lessU32);

const Walker = struct {
    gpa: std.mem.Allocator,
    code: []const u8,
    code_va: u32,
    /// One flag per code byte: set once a decoded instruction covers it. Bounds the
    /// walk to one decode per byte (T-03-02).
    covered: []bool,
    /// Function starts keyed by VA.
    records: std.AutoHashMap(u32, Record),
    /// Starts not yet walked. The lowest VA is taken first.
    pending: Pending,
    rejections: std.ArrayList(Rejection),
    undecodable: u32 = 0,
    indirect_pending: u32 = 0,

    fn init(gpa: std.mem.Allocator, code: []const u8, code_va: u32) !Walker {
        const covered = try gpa.alloc(bool, code.len);
        @memset(covered, false);
        return .{
            .gpa = gpa,
            .code = code,
            .code_va = code_va,
            .covered = covered,
            .records = std.AutoHashMap(u32, Record).init(gpa),
            .pending = Pending.initContext({}),
            .rejections = .empty,
        };
    }

    /// Frees everything the walker still owns. Rejections moved out by `discover`
    /// are no longer in the list, so this does not free them twice.
    fn deinit(self: *Walker) void {
        self.gpa.free(self.covered);
        self.records.deinit();
        self.pending.deinit(self.gpa);
        self.rejections.deinit(self.gpa);
    }

    /// Offset of `va` inside the code range, or null when it lies outside it.
    fn offsetOf(self: *const Walker, va: u32) ?usize {
        const base: u64 = self.code_va;
        const v: u64 = va;
        if (v < base) return null;
        const off = v - base;
        if (off >= self.code.len) return null;
        return @intCast(off);
    }

    /// Record a function start. One record per VA; a new clue replaces the recorded
    /// one only when it ranks higher (lower rank number), so the result does not
    /// depend on the order the clues are found.
    fn addStart(self: *Walker, va: u32, clue: Clue) !void {
        const gop = try self.records.getOrPut(va);
        if (gop.found_existing) {
            if (clueRank(clue) < clueRank(gop.value_ptr.clue)) gop.value_ptr.clue = clue;
            return;
        }
        gop.value_ptr.* = .{ .clue = clue, .end = va };
        try self.pending.push(self.gpa, va);
    }

    fn reject(self: *Walker, target: u32, from: u32, reason: []const u8) !void {
        try self.rejections.append(self.gpa, .{ .va = target, .from = from, .reason = reason });
    }

    /// Walk every block reachable from `start` without leaving the function, and
    /// record the largest block end as the function end.
    fn walkFunction(self: *Walker, start: u32) !void {
        const start_off = self.offsetOf(start) orelse return;
        var blocks: std.ArrayList(usize) = .empty;
        defer blocks.deinit(self.gpa);
        var end: u32 = start;
        try blocks.append(self.gpa, start_off);
        while (blocks.pop()) |off| try self.walkBlock(off, &blocks, &end);
        if (self.records.getPtr(start)) |rec| rec.end = end;
    }

    /// Decode one straight-line block from `block_off`, stopping at a return, ud2,
    /// an unconditional branch, an uncovered byte run end, or an undecodable byte.
    fn walkBlock(self: *Walker, block_off: usize, blocks: *std.ArrayList(usize), end: *u32) !void {
        var off = block_off;
        while (off < self.code.len and !self.covered[off]) {
            const va: u32 = self.code_va +% @as(u32, @truncate(off));
            const d = decode.decodeOne(self.code[off..], va);
            if (!d.ok) {
                self.undecodable += 1;
                return;
            }
            const len: usize = d.insn.length;
            if (len == 0 or len > self.code.len - off) {
                self.undecodable += 1;
                return;
            }
            @memset(self.covered[off .. off + len], true);

            const insn_end: u32 = va +% @as(u32, @truncate(len));
            if (insn_end > end.*) end.* = insn_end;

            const mn = decode.mnemonic(&d.insn);
            const cat = decode.categoryName(&d.insn);
            const target = decode.branchTarget(&d.insn);

            if (std.mem.eql(u8, cat, "RET") or std.mem.eql(u8, mn, "ud2")) return;

            if (std.mem.eql(u8, cat, "CALL")) {
                if (target) |t| {
                    if (self.offsetOf(t) != null) {
                        try self.addStart(t, .call);
                    } else {
                        try self.reject(t, va, reason_call_outside);
                    }
                } else {
                    self.indirect_pending += 1;
                }
            } else if (std.mem.eql(u8, cat, "UNCOND_BR")) {
                if (target) |t| {
                    if (self.offsetOf(t)) |toff| {
                        try blocks.append(self.gpa, toff);
                    } else {
                        try self.reject(t, va, reason_jump_outside);
                    }
                } else {
                    self.indirect_pending += 1;
                }
                return;
            } else if (std.mem.eql(u8, cat, "COND_BR")) {
                if (target) |t| {
                    if (self.offsetOf(t)) |toff| {
                        try blocks.append(self.gpa, toff);
                    } else {
                        try self.reject(t, va, reason_jump_outside);
                    }
                }
            }

            off += len;
        }
    }
};

fn lessFunction(_: void, a: Function, b: Function) bool {
    return a.va < b.va;
}

fn lessRejection(_: void, a: Rejection, b: Rejection) bool {
    if (a.from != b.from) return a.from < b.from;
    return a.va < b.va;
}

/// Discover functions in `code`, which starts at `code_va`, beginning at `entry_va`.
/// The caller frees the result with `Analysis.deinit`.
pub fn discover(gpa: std.mem.Allocator, code: []const u8, code_va: u32, entry_va: u32) !Analysis {
    var w = try Walker.init(gpa, code, code_va);
    defer w.deinit();

    if (w.offsetOf(entry_va) == null) return error.EntryOutsideCode;
    try w.addStart(entry_va, .entry);
    while (w.pending.pop()) |start| try w.walkFunction(start);

    var functions: std.ArrayList(Function) = .empty;
    errdefer functions.deinit(gpa);
    var it = w.records.iterator();
    while (it.next()) |e| {
        try functions.append(gpa, .{ .va = e.key_ptr.*, .end = e.value_ptr.end, .clue = e.value_ptr.clue });
    }
    std.mem.sort(Function, functions.items, {}, lessFunction);

    const rejections = try w.rejections.toOwnedSlice(gpa);
    errdefer gpa.free(rejections);
    std.mem.sort(Rejection, rejections, {}, lessRejection);

    return .{
        .functions = try functions.toOwnedSlice(gpa),
        .rejections = rejections,
        .undecodable = w.undecodable,
        .indirect_pending = w.indirect_pending,
    };
}

// Synthetic-code tests. Each code slice starts at VA 0x00401000 and is passed
// straight to `discover`; no PE image is needed.

test "discover (1): entry calls a second function and returns" {
    const gpa = testing.allocator;
    // 0: call +0x0b (to 0x401010), 5: ret, 6..15: nop padding, 16: ret.
    const code = [_]u8{
        0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0xc3,
    };
    var a = try discover(gpa, &code, 0x00401000, 0x00401000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(@as(u32, 0x00401000), a.functions[0].va);
    try testing.expectEqual(Clue.entry, a.functions[0].clue);
    try testing.expectEqual(@as(u32, 0x00401010), a.functions[1].va);
    try testing.expectEqual(Clue.call, a.functions[1].clue);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
    try testing.expectEqual(@as(u32, 0), a.indirect_pending);
    try testing.expectEqual(@as(u32, 0), a.undecodable);
}

test "discover (2): call target outside code is a rejection, not a function" {
    const gpa = testing.allocator;
    // call rel32 to 0x00500000 (outside the 0x401000-based code), then ret.
    const code = [_]u8{ 0xe8, 0xfb, 0xef, 0x0f, 0x00, 0xc3 };
    var a = try discover(gpa, &code, 0x00401000, 0x00401000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 0x00401000), a.functions[0].va);
    try testing.expectEqual(@as(usize, 1), a.rejections.len);
    try testing.expectEqual(@as(u32, 0x00500000), a.rejections[0].va);
    try testing.expectEqual(@as(u32, 0x00401000), a.rejections[0].from);
    try testing.expectEqualStrings("call target outside .text", a.rejections[0].reason);
}

test "discover (3): function end is the largest block end, so size follows it" {
    const gpa = testing.allocator;
    // 0: jz +5 (to 0x401007), 2: ret, 3..6: nop padding (unreached),
    // 7: nop, 8: nop, 9: ret. The second block ends at offset 10.
    const code = [_]u8{ 0x74, 0x05, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3 };
    var a = try discover(gpa, &code, 0x00401000, 0x00401000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 0x0040100a), a.functions[0].end);
    try testing.expectEqual(@as(u32, 10), a.functions[0].size());
}

test "discover (4): call eax is counted as an indirect site, not a rejection" {
    const gpa = testing.allocator;
    const code = [_]u8{ 0xff, 0xd0, 0xc3 };
    var a = try discover(gpa, &code, 0x00401000, 0x00401000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(u32, 1), a.indirect_pending);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
    try testing.expectEqual(@as(usize, 1), a.functions.len);
}

test "discover (5): clue precedence is independent of the order clues are found" {
    const gpa = testing.allocator;
    const code = [_]u8{0xc3};
    inline for ([_]bool{ true, false }) |entry_first| {
        var w = try Walker.init(gpa, &code, 0x00401000);
        defer w.deinit();
        if (entry_first) {
            try w.addStart(0x00401000, .entry);
            try w.addStart(0x00401000, .call);
        } else {
            try w.addStart(0x00401000, .call);
            try w.addStart(0x00401000, .entry);
        }
        try testing.expectEqual(Clue.entry, w.records.get(0x00401000).?.clue);
        try testing.expectEqual(@as(u32, 1), w.records.count());
    }
}

test "discover (6): a direct self-call on the entry keeps clue entry" {
    const gpa = testing.allocator;
    // 0: call -5 (to 0x401000, the entry itself), 5: ret.
    const code = [_]u8{ 0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3 };
    var a = try discover(gpa, &code, 0x00401000, 0x00401000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(Clue.entry, a.functions[0].clue);
}
