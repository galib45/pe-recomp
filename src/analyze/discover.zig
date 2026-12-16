//! Function discovery over one executable code range (Phase 3, ANL-01).
//!
//! Plan 03-01 starts from the entry point and follows direct calls (D-01 entry and
//! call clues) and rejects call and jump targets outside the code (D-02). Plan 03-02
//! adds the two start sources that need no decoding: relocation-marked data words in
//! non-executable sections (clue data_ptr) and config seeds and entry points (clues
//! seed and entry). A target of any of these outside the code is a rejection. The
//! thunk clue exists in `Clue` but has no producer yet.

const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");
const config = @import("../config/config.zig");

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
    /// Address that named the start: the calling instruction for `call`, the data
    /// word's address for `data_ptr`, 0 for `entry` and `seed` (named by the config
    /// or the PE header, not by an instruction).
    from: u32,

    pub fn size(self: Function) u32 {
        return self.end - self.va;
    }
};

pub const Rejection = struct {
    /// Target address that was rejected.
    va: u32,
    /// Address of the instruction or data word that named the target; 0 when the
    /// config named it.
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
    /// Relocated words with no readable target: the site lies in no section, its
    /// section has no file bytes, or its file offset runs past the file. These are
    /// counted, not rejections, because there is no target to name. Sites in
    /// executable sections are not counted here (plan 03-03 classifies them).
    reloc_skipped: u32,
    /// The config skip ranges, borrowed from `Inputs`. Plan 03-03 applies them.
    skip_ranges: []const config.Range,

    pub fn deinit(self: Analysis, gpa: std.mem.Allocator) void {
        gpa.free(self.functions);
        gpa.free(self.rejections);
    }
};

pub const reason_call_outside = "call target outside .text";
pub const reason_jump_outside = "jump target outside .text";
pub const reason_seed_outside = "seed outside .text";
pub const reason_entry_point_outside = "entry point outside .text";
pub const reason_data_outside_text = "data pointer outside .text";
pub const reason_data_outside_any = "data pointer outside any section";

/// Everything `discover` reads. Only `code`, `code_va`, `image_base` and `entry_va`
/// are required; the rest default to empty, which disables that clue source.
pub const Inputs = struct {
    /// Code bytes of the executable section, starting at `code_va`.
    code: []const u8,
    code_va: u32,
    /// Image base. Relocated words store absolute VAs under this base.
    image_base: u32,
    /// VA of the PE entry point. It must lie inside `code`.
    entry_va: u32,
    /// Whole file bytes, read for relocated data words.
    file: []const u8 = &.{},
    /// Section table of the image, used to find and read data words.
    sections: []const pe32.SectionInfo = &.{},
    /// Every HIGHLOW site RVA, sorted (from `relocs.highlowSites`).
    highlow_sites: []const u32 = &.{},
    /// Config entry points, as VAs. Clue `entry`.
    entry_points: []const u32 = &.{},
    /// Config seeds, as VAs. Clue `seed`.
    seeds: []const u32 = &.{},
    skip_ranges: []const config.Range = &.{},
};

const Record = struct { clue: Clue, end: u32, from: u32 };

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
        const lo: u64 = self.code_va;
        const v: u64 = va;
        if (v < lo) return null;
        const off = v - lo;
        if (off >= self.code.len) return null;
        return @intCast(off);
    }

    /// Record a function start. One record per VA; a new clue replaces the recorded
    /// one only when it ranks higher (lower rank number), so the result does not
    /// depend on the order the clues are found. The `from` of the winning clue is kept.
    fn addStart(self: *Walker, va: u32, clue: Clue, from: u32) !void {
        const gop = try self.records.getOrPut(va);
        if (gop.found_existing) {
            if (clueRank(clue) < clueRank(gop.value_ptr.clue)) {
                gop.value_ptr.clue = clue;
                gop.value_ptr.from = from;
            }
            return;
        }
        gop.value_ptr.* = .{ .clue = clue, .end = va, .from = from };
        try self.pending.push(self.gpa, va);
    }

    /// A config-named start: a start inside the code, or a rejection outside it.
    fn startOrReject(self: *Walker, va: u32, clue: Clue, reason: []const u8) !void {
        if (self.offsetOf(va) != null) return self.addStart(va, clue, 0);
        try self.reject(va, 0, reason);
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
                        try self.addStart(t, .call, va);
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

/// A data-pointer start: the stored VA and the data word's address.
const Candidate = struct { va: u32, from: u32 };

fn lessCandidate(_: void, a: Candidate, b: Candidate) bool {
    if (a.va != b.va) return a.va < b.va;
    return a.from < b.from;
}

/// D-01 clue 4 and the D-02 rule for data words. Each HIGHLOW site outside an
/// executable section is read as a stored VA. A stored VA inside the code is a
/// data_ptr candidate; any other stored VA is a rejection that names the word's
/// address. A site with no readable target is counted in `skipped`, never dropped
/// silently: it lies in no section, its section has no file bytes, or its file offset
/// runs past the file.
fn collectDataPointers(
    gpa: std.mem.Allocator,
    w: *Walker,
    in: Inputs,
    candidates: *std.ArrayList(Candidate),
    skipped: *u32,
) !void {
    for (in.highlow_sites) |site_rva| {
        const idx = pe32.sectionForRva(in.sections, site_rva) orelse {
            skipped.* += 1;
            continue;
        };
        // Executable-section sites are classified by plan 03-03, not here.
        if (pe32.isExecutable(in.sections[idx].characteristics)) continue;

        const off = pe32.rvaToOffset(in.sections, site_rva) orelse {
            skipped.* += 1;
            continue;
        };
        if (@as(u64, off) + 4 > in.file.len) {
            skipped.* += 1;
            continue;
        }

        const site_va = in.image_base +% site_rva;
        const stored = std.mem.readInt(u32, in.file[off..][0..4], .little);
        if (w.offsetOf(stored) != null) {
            try candidates.append(gpa, .{ .va = stored, .from = site_va });
            continue;
        }

        const stored_rva = stored -% in.image_base;
        const reason = if (pe32.sectionForRva(in.sections, stored_rva) != null)
            reason_data_outside_text
        else
            reason_data_outside_any;
        try w.reject(stored, site_va, reason);
    }
}

fn lessFunction(_: void, a: Function, b: Function) bool {
    return a.va < b.va;
}

fn lessRejection(_: void, a: Rejection, b: Rejection) bool {
    if (a.from != b.from) return a.from < b.from;
    return a.va < b.va;
}

/// Discover functions in the code described by `in`. The caller frees the result
/// with `Analysis.deinit`.
pub fn discover(gpa: std.mem.Allocator, in: Inputs) !Analysis {
    var w = try Walker.init(gpa, in.code, in.code_va);
    defer w.deinit();

    if (w.offsetOf(in.entry_va) == null) return error.EntryOutsideCode;
    try w.addStart(in.entry_va, .entry, 0);

    // Config starts. A target outside the code is a rejection, not fatal: the PE
    // entry point still decides whether analysis runs.
    for (in.entry_points) |va| try w.startOrReject(va, .entry, reason_entry_point_outside);
    for (in.seeds) |va| try w.startOrReject(va, .seed, reason_seed_outside);

    // Data pointers are added in (va, from) order so output does not depend on the
    // order of the relocation sites.
    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(gpa);
    var reloc_skipped: u32 = 0;
    try collectDataPointers(gpa, &w, in, &candidates, &reloc_skipped);
    std.mem.sort(Candidate, candidates.items, {}, lessCandidate);
    for (candidates.items) |c| try w.addStart(c.va, .data_ptr, c.from);

    while (w.pending.pop()) |start| try w.walkFunction(start);

    var functions: std.ArrayList(Function) = .empty;
    errdefer functions.deinit(gpa);
    var it = w.records.iterator();
    while (it.next()) |e| {
        try functions.append(gpa, .{
            .va = e.key_ptr.*,
            .end = e.value_ptr.end,
            .clue = e.value_ptr.clue,
            .from = e.value_ptr.from,
        });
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
        .reloc_skipped = reloc_skipped,
        .skip_ranges = in.skip_ranges,
    };
}

// Synthetic-code tests. Each code slice starts at VA 0x00401000 (image base
// 0x00400000) and is passed straight to `discover`. Data tests build a PE image.

const base: u32 = 0x00400000;

test "discover (1): entry calls a second function and returns" {
    const gpa = testing.allocator;
    // 0: call +0x0b (to 0x401010), 5: ret, 6..15: nop padding, 16: ret.
    const code = [_]u8{
        0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0xc3,
    };
    var a = try discover(gpa, .{ .code = &code, .code_va = 0x00401000, .image_base = base, .entry_va = 0x00401000 });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(@as(u32, 0x00401000), a.functions[0].va);
    try testing.expectEqual(Clue.entry, a.functions[0].clue);
    try testing.expectEqual(@as(u32, 0x00401010), a.functions[1].va);
    try testing.expectEqual(Clue.call, a.functions[1].clue);
    try testing.expectEqual(@as(u32, 0x00401000), a.functions[1].from);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
    try testing.expectEqual(@as(u32, 0), a.indirect_pending);
    try testing.expectEqual(@as(u32, 0), a.undecodable);
}

test "discover (2): call target outside code is a rejection, not a function" {
    const gpa = testing.allocator;
    // call rel32 to 0x00500000 (outside the 0x401000-based code), then ret.
    const code = [_]u8{ 0xe8, 0xfb, 0xef, 0x0f, 0x00, 0xc3 };
    var a = try discover(gpa, .{ .code = &code, .code_va = 0x00401000, .image_base = base, .entry_va = 0x00401000 });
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
    var a = try discover(gpa, .{ .code = &code, .code_va = 0x00401000, .image_base = base, .entry_va = 0x00401000 });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 0x0040100a), a.functions[0].end);
    try testing.expectEqual(@as(u32, 10), a.functions[0].size());
}

test "discover (4): call eax is counted as an indirect site, not a rejection" {
    const gpa = testing.allocator;
    const code = [_]u8{ 0xff, 0xd0, 0xc3 };
    var a = try discover(gpa, .{ .code = &code, .code_va = 0x00401000, .image_base = base, .entry_va = 0x00401000 });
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
            try w.addStart(0x00401000, .entry, 0);
            try w.addStart(0x00401000, .call, 0x00401005);
        } else {
            try w.addStart(0x00401000, .call, 0x00401005);
            try w.addStart(0x00401000, .entry, 0);
        }
        try testing.expectEqual(Clue.entry, w.records.get(0x00401000).?.clue);
        try testing.expectEqual(@as(u32, 1), w.records.count());
    }
}

test "discover (6): a direct self-call on the entry keeps clue entry" {
    const gpa = testing.allocator;
    // 0: call -5 (to 0x401000, the entry itself), 5: ret.
    const code = [_]u8{ 0xe8, 0xfb, 0xff, 0xff, 0xff, 0xc3 };
    var a = try discover(gpa, .{ .code = &code, .code_va = 0x00401000, .image_base = base, .entry_va = 0x00401000 });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(Clue.entry, a.functions[0].clue);
}

test "discover (7): config seed inside code is clue seed; outside is a rejection" {
    const gpa = testing.allocator;
    // 0: ret, 0x10: ret, padding between.
    var code: [0x11]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xc3;
    code[0x10] = 0xc3;
    const seeds = [_]u32{ 0x00401010, 0x00500000 };
    var a = try discover(gpa, .{
        .code = &code,
        .code_va = 0x00401000,
        .image_base = base,
        .entry_va = 0x00401000,
        .seeds = &seeds,
    });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(Clue.seed, a.functions[1].clue);
    try testing.expectEqual(@as(usize, 1), a.rejections.len);
    try testing.expectEqual(@as(u32, 0x00500000), a.rejections[0].va);
    try testing.expectEqual(@as(u32, 0), a.rejections[0].from);
    try testing.expectEqualStrings(reason_seed_outside, a.rejections[0].reason);
}

// --- data words (D-01 clue 4, D-02) ------------------------------------------

/// A PE image: .text at RVA 0x1000 (code is passed to discover separately), .data at
/// RVA 0x5000 holding one relocated word per `offs[i]`, with stored value `values[i]`.
/// The base relocation table is the HIGHLOW block for page 0x5000. The caller frees it.
fn dataImage(gpa: std.mem.Allocator, offs: []const u16, values: []const u32) ![]u8 {
    const block_len: u32 = @intCast(8 + 2 * offs.len);
    const bytes = try relocs.relocImage(gpa, block_len, .{ .rva = 0x7000, .size = block_len });
    relocs.put32(bytes, 0x6400, 0x5000);
    relocs.put32(bytes, 0x6404, block_len);
    for (offs, values, 0..) |off, v, i| {
        relocs.put16(bytes, 0x6408 + 2 * i, 0x3000 | off);
        relocs.put32(bytes, @as(usize, 0x4400) + off, v);
    }
    return bytes;
}

/// Run discovery on a relocs-built image: the sites come from the relocation table,
/// and the code is `code` at image_base + 0x1000.
fn runDiscover(gpa: std.mem.Allocator, bytes: []const u8, code: []const u8, entry_va: u32) !Analysis {
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    try testing.expectEqual(base, layout.image_base);
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    return discover(gpa, .{
        .code = code,
        .code_va = base + 0x1000,
        .image_base = base,
        .entry_va = entry_va,
        .file = bytes,
        .sections = layout.sections,
        .highlow_sites = sites,
    });
}

test "discover (B1): a relocated .data word pointing into .text makes a data_ptr function" {
    const gpa = testing.allocator;
    // 0x1000: ret (entry). 0x1008: ret, reached only by the data word at RVA 0x5000.
    const code = [_]u8{ 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3 };
    const bytes = try dataImage(gpa, &.{0x0000}, &.{base + 0x1008});
    defer gpa.free(bytes);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(base + 0x1008, a.functions[1].va);
    try testing.expectEqual(Clue.data_ptr, a.functions[1].clue);
    try testing.expectEqual(base + 0x5000, a.functions[1].from);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
    try testing.expectEqual(@as(u32, 0), a.reloc_skipped);
}

test "discover (B2): a relocated word pointing into .data is one rejection with its address and reason" {
    const gpa = testing.allocator;
    const code = [_]u8{0xc3};
    const bytes = try dataImage(gpa, &.{0x0000}, &.{base + 0x5100});
    defer gpa.free(bytes);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(usize, 1), a.rejections.len);
    try testing.expectEqual(base + 0x5100, a.rejections[0].va);
    try testing.expectEqual(base + 0x5000, a.rejections[0].from);
    try testing.expectEqualStrings("data pointer outside .text", a.rejections[0].reason);
}

test "discover (B3): a relocated word pointing into no section is listed, not dropped" {
    const gpa = testing.allocator;
    const code = [_]u8{0xc3};
    const bytes = try dataImage(gpa, &.{0x0000}, &.{base + 0x9000});
    defer gpa.free(bytes);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(usize, 1), a.rejections.len);
    try testing.expectEqual(base + 0x9000, a.rejections[0].va);
    try testing.expectEqualStrings("data pointer outside any section", a.rejections[0].reason);
    try testing.expectEqual(@as(u32, 0), a.reloc_skipped);
}

test "discover (B4): a data word and a direct call to the same .text VA give clue data_ptr once" {
    const gpa = testing.allocator;
    // 0: call +3 (to 0x1008), 5: ret, 6..7: nop, 8: ret. The data word stores 0x1008 too.
    const code = [_]u8{ 0xe8, 0x03, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90, 0xc3 };
    const bytes = try dataImage(gpa, &.{0x0000}, &.{base + 0x1008});
    defer gpa.free(bytes);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(base + 0x1000, a.functions[0].va);
    try testing.expectEqual(base + 0x1008, a.functions[1].va);
    try testing.expectEqual(Clue.data_ptr, a.functions[1].clue);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
}

test "discover (B5): a relocation site in no section is counted in reloc_skipped" {
    const gpa = testing.allocator;
    const code = [_]u8{0xc3};
    // A HIGHLOW block for page 0x9000, which no section covers.
    const bytes = try relocs.relocImage(gpa, 10, .{ .rva = 0x7000, .size = 10 });
    defer gpa.free(bytes);
    relocs.put32(bytes, 0x6400, 0x9000);
    relocs.put32(bytes, 0x6404, 10);
    relocs.put16(bytes, 0x6408, 0x3100);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(u32, 1), a.reloc_skipped);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
    try testing.expectEqual(@as(usize, 1), a.functions.len);
}
