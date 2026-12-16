//! Function discovery over one executable code range (Phase 3, ANL-01, ANL-02).
//!
//! Plan 03-01 starts from the entry point and follows direct calls (D-01 entry and call
//! clues) and rejects call and jump targets outside the code (D-02). Plan 03-02 adds the
//! relocation-marked data words in non-executable sections (clue data_ptr), and config
//! seeds and entry points (clues seed and entry). Plan 03-03 keeps data out of the
//! decoder: relocation-run jump tables, relocated code-section words that are not table
//! entries (clue data_ptr), config skip ranges and data constants (D-08) are written to
//! an excluded-byte map. A block that starts on, or an instruction that straddles, an
//! excluded byte is recorded as ambiguous (D-07) and not decoded. The map depends on the
//! data constants found by decoding, so the walk runs in passes until the map and the
//! function starts stop changing (at most `max_exclusion_passes`). The thunk clue exists
//! in `Clue` but has no producer yet.

const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");
const config = @import("../config/config.zig");
const tables = @import("tables.zig");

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

/// A jump table found from a relocation run (D-05). `va` is its first entry.
pub const Table = struct { va: u32, entries: u32 };

pub const Analysis = struct {
    /// Sorted by VA.
    functions: []Function,
    /// Sorted by (from, va).
    rejections: []Rejection,
    /// Sorted by VA. Tables with zero entries are kept, not hidden.
    tables: []Table,
    /// Sorted, one entry per address: a block start or an instruction that touched
    /// excluded bytes (D-07). Each one is printed and counted, none is dropped. The
    /// count is printed as `excluded_overlap`.
    ambiguous: []u32,
    undecodable: u32,
    /// Indirect call and jump sites seen so far (all of them; plan 04 splits them).
    indirect_pending: u32,
    /// Relocated words with no readable target: the site lies in no section, its
    /// section has no file bytes, or its file offset runs past the file. These are
    /// counted, not rejections, because there is no target to name.
    reloc_skipped: u32,
    /// The config skip ranges, borrowed from `Inputs`.
    skip_ranges: []const config.Range,
    /// Instructions decoded in the final pass.
    decoded: u32,
    /// Code bytes excluded from decoding in the final pass.
    excluded_count: u32,
    /// Exclusion passes run.
    passes: u32,
    /// False only when `max_exclusion_passes` stopped the fixpoint.
    converged: bool,
    /// Block starts still queued when the bound stopped the fixpoint.
    unresolved_queued: u32,

    pub fn deinit(self: Analysis, gpa: std.mem.Allocator) void {
        gpa.free(self.functions);
        gpa.free(self.rejections);
        gpa.free(self.tables);
        gpa.free(self.ambiguous);
    }
};

/// The bound on exclusion passes (T-03-07). Non-convergence is printed, not looped on.
pub const max_exclusion_passes: u32 = 8;

pub const reason_call_outside = "call target outside .text";
pub const reason_jump_outside = "jump target outside .text";
pub const reason_seed_outside = "seed outside .text";
pub const reason_entry_point_outside = "entry point outside .text";
pub const reason_data_outside_text = "data pointer outside .text";
pub const reason_data_outside_any = "data pointer outside any section";
pub const reason_block_outside = "block start outside .text";
pub const reason_ambiguous = "decode overlaps excluded bytes";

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
    /// Whole file bytes, read for relocated words and table entries.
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

/// VA of a block start or a call target that is a function start, keyed by VA.
const Record = struct { clue: Clue, end: u32, from: u32 };

fn lessU32(_: void, a: u32, b: u32) std.math.Order {
    return std.math.order(a, b);
}

fn lessAsc(_: void, a: u32, b: u32) bool {
    return a < b;
}

const Pending = std.PriorityQueue(u32, void, lessU32);

/// Addresses reached by a decoded instruction in any pass. Sticky: it only grows.
const CodeRefs = std.AutoHashMap(u32, void);

/// A data constant named by a non-branch memory operand (D-08 rule c): `len` bytes at `va`.
const DataConst = struct { va: u32, len: u32 };

/// Offset of `va` inside the code bytes, or null when it lies outside them.
fn codeOffset(va: u32, code_va: u32, code_len: usize) ?usize {
    const lo: u64 = code_va;
    const v: u64 = va;
    if (v < lo) return null;
    const off = v - lo;
    if (off >= @as(u64, code_len)) return null;
    return @intCast(off);
}

/// Marks the code bytes in [start, end) as excluded. The range is clipped to the code.
fn markRange(excluded: []bool, code_va: u32, start: u64, end: u64) void {
    const lo: u64 = code_va;
    const hi: u64 = lo + excluded.len;
    const a = @max(start, lo);
    const b = @min(end, hi);
    if (a >= b) return;
    @memset(excluded[@intCast(a - lo)..@intCast(b - lo)], true);
}

const Walker = struct {
    gpa: std.mem.Allocator,
    code: []const u8,
    code_va: u32,
    /// One flag per code byte. A decode may not start on, or cover, an excluded byte.
    excluded: []const bool,
    /// Every address reached by a decoded instruction, in any pass. Owned by `discover`.
    code_refs: *CodeRefs,
    /// One flag per code byte: set once a decoded instruction covers it. Bounds the
    /// walk to one decode per byte (T-03-02).
    covered: []bool,
    /// Function starts keyed by VA.
    records: std.AutoHashMap(u32, Record),
    /// Starts not yet walked. The lowest VA is taken first.
    pending: Pending,
    rejections: std.ArrayList(Rejection),
    /// Addresses where a decode touched excluded bytes (D-07).
    ambiguous: std.AutoHashMap(u32, void),
    /// Data constants named by decoded instructions in this pass (D-08).
    data_consts: std.ArrayList(DataConst),
    /// Block starts queued for the next pass. Nothing in plan 03-03 adds to it; plan 04
    /// queues table entries here.
    queued: std.ArrayList(u32),
    undecodable: u32 = 0,
    indirect_pending: u32 = 0,
    decoded: u32 = 0,

    fn init(
        gpa: std.mem.Allocator,
        code: []const u8,
        code_va: u32,
        excluded: []const bool,
        code_refs: *CodeRefs,
    ) !Walker {
        const covered = try gpa.alloc(bool, code.len);
        @memset(covered, false);
        return .{
            .gpa = gpa,
            .code = code,
            .code_va = code_va,
            .excluded = excluded,
            .code_refs = code_refs,
            .covered = covered,
            .records = std.AutoHashMap(u32, Record).init(gpa),
            .pending = Pending.initContext({}),
            .rejections = .empty,
            .ambiguous = std.AutoHashMap(u32, void).init(gpa),
            .data_consts = .empty,
            .queued = .empty,
        };
    }

    /// Frees everything the walker still owns. Lists moved out by `runPass` are empty
    /// by then, so nothing is freed twice.
    fn deinit(self: *Walker) void {
        self.gpa.free(self.covered);
        self.records.deinit();
        self.pending.deinit(self.gpa);
        self.rejections.deinit(self.gpa);
        self.ambiguous.deinit();
        self.data_consts.deinit(self.gpa);
        self.queued.deinit(self.gpa);
    }

    /// Offset of `va` inside the code range, or null when it lies outside it.
    fn offsetOf(self: *const Walker, va: u32) ?usize {
        return codeOffset(va, self.code_va, self.code.len);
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

    fn reject(self: *Walker, target: u32, from: u32, reason: []const u8) !void {
        try self.rejections.append(self.gpa, .{ .va = target, .from = from, .reason = reason });
    }

    fn drainPending(self: *Walker) !void {
        while (self.pending.pop()) |start| try self.walkFunction(start);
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

    /// A queued block start (a config block, or a table entry queued by plan 04). It is
    /// decoded as a block; it is not a function start, so no record is made for it.
    fn walkQueued(self: *Walker, va: u32) !void {
        const off = self.offsetOf(va) orelse return self.reject(va, 0, reason_block_outside);
        var blocks: std.ArrayList(usize) = .empty;
        defer blocks.deinit(self.gpa);
        var end: u32 = va;
        try blocks.append(self.gpa, off);
        while (blocks.pop()) |b| try self.walkBlock(b, &blocks, &end);
    }

    /// Decode one straight-line block from `block_off`, stopping at a return, ud2,
    /// an unconditional branch, an uncovered byte run end, an undecodable byte, or an
    /// excluded byte (D-07).
    fn walkBlock(self: *Walker, block_off: usize, blocks: *std.ArrayList(usize), end: *u32) !void {
        var off = block_off;
        while (off < self.code.len and !self.covered[off]) {
            const va: u32 = self.code_va +% @as(u32, @truncate(off));
            // A block may not start on an excluded byte.
            if (self.excluded[off]) return self.markAmbiguous(va);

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
            // An instruction may not cover an excluded byte. Nothing decoded is kept.
            if (std.mem.indexOfScalar(bool, self.excluded[off .. off + len], true) != null) {
                return self.markAmbiguous(va);
            }
            @memset(self.covered[off .. off + len], true);
            self.decoded += 1;
            try self.code_refs.put(va, {});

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
            } else {
                try self.noteDataConsts(&d.insn);
            }

            off += len;
        }
    }

    fn markAmbiguous(self: *Walker, va: u32) !void {
        try self.ambiguous.put(va, {});
    }

    /// D-08 rule c input: a non-branch instruction whose memory operand is an absolute
    /// address inside the code names a data constant there.
    fn noteDataConsts(self: *Walker, insn: *const decode.Insn) !void {
        var i: usize = 0;
        while (decode.operand(insn, i)) |op| : (i += 1) {
            if (op.type != decode.operand_memory) continue;
            if (op.mem_base != decode.register_none or op.mem_index != decode.register_none) continue;
            if (op.mem_has_disp == 0) continue;
            const addr: u32 = @truncate(@as(u64, @bitCast(op.mem_disp)));
            if (self.offsetOf(addr) == null) continue;
            const len: u32 = @max(1, op.size_bits / 8);
            try self.data_consts.append(self.gpa, .{ .va = addr, .len = len });
        }
    }
};

/// A data-pointer start: the stored VA and the data word's address.
const Candidate = struct { va: u32, from: u32 };

fn lessCandidate(_: void, a: Candidate, b: Candidate) bool {
    if (a.va != b.va) return a.va < b.va;
    return a.from < b.from;
}

/// A start known before any decoding: its VA, clue and naming address.
const Start = struct { va: u32, clue: Clue, from: u32 };

/// Everything that does not depend on decoding. Computed once, before the first pass.
const Static = struct {
    starts: []Start,
    rejections: []Rejection,
    tables: []Table,
    reloc_skipped: u32,

    fn deinit(self: Static, gpa: std.mem.Allocator) void {
        gpa.free(self.starts);
        gpa.free(self.rejections);
        gpa.free(self.tables);
    }
};

/// A config start: a start inside the code, or a rejection outside it.
fn staticStart(
    gpa: std.mem.Allocator,
    in: Inputs,
    starts: *std.ArrayList(Start),
    rejs: *std.ArrayList(Rejection),
    va: u32,
    clue: Clue,
    reason: []const u8,
) !void {
    if (codeOffset(va, in.code_va, in.code.len) != null) {
        try starts.append(gpa, .{ .va = va, .clue = clue, .from = 0 });
        return;
    }
    try rejs.append(gpa, .{ .va = va, .from = 0, .reason = reason });
}

/// D-01 clue 4 and the D-02 rule for data words. Each HIGHLOW site outside an
/// executable section is read as a stored VA. A stored VA inside the code is a
/// candidate; any other stored VA is a rejection that names the word's address. Returns
/// the count of sites with no readable target. Those are never dropped silently.
fn collectDataPointers(
    gpa: std.mem.Allocator,
    in: Inputs,
    cands: *std.ArrayList(Candidate),
    rejs: *std.ArrayList(Rejection),
) !u32 {
    var skipped: u32 = 0;
    for (in.highlow_sites) |site_rva| {
        const idx = pe32.sectionForRva(in.sections, site_rva) orelse {
            skipped += 1;
            continue;
        };
        // Executable-section sites are classified by `tables.codeSitePointers`.
        if (pe32.isExecutable(in.sections[idx].characteristics)) continue;

        const off = pe32.rvaToOffset(in.sections, site_rva) orelse {
            skipped += 1;
            continue;
        };
        if (@as(u64, off) + 4 > in.file.len) {
            skipped += 1;
            continue;
        }

        const site_va = in.image_base +% site_rva;
        const stored = std.mem.readInt(u32, in.file[off..][0..4], .little);
        if (codeOffset(stored, in.code_va, in.code.len) != null) {
            try cands.append(gpa, .{ .va = stored, .from = site_va });
            continue;
        }

        const stored_rva = stored -% in.image_base;
        const reason = if (pe32.sectionForRva(in.sections, stored_rva) != null)
            reason_data_outside_text
        else
            reason_data_outside_any;
        try rejs.append(gpa, .{ .va = stored, .from = site_va, .reason = reason });
    }
    return skipped;
}

fn buildStatic(gpa: std.mem.Allocator, in: Inputs) !Static {
    var starts: std.ArrayList(Start) = .empty;
    errdefer starts.deinit(gpa);
    var rejs: std.ArrayList(Rejection) = .empty;
    errdefer rejs.deinit(gpa);

    try starts.append(gpa, .{ .va = in.entry_va, .clue = .entry, .from = 0 });
    // Config starts. A target outside the code is a rejection, not fatal: the PE entry
    // point still decides whether analysis runs.
    for (in.entry_points) |va| try staticStart(gpa, in, &starts, &rejs, va, .entry, reason_entry_point_outside);
    for (in.seeds) |va| try staticStart(gpa, in, &starts, &rejs, va, .seed, reason_seed_outside);

    // Data pointers are added in (va, from) order so output does not depend on the
    // order of the relocation sites.
    var cands: std.ArrayList(Candidate) = .empty;
    defer cands.deinit(gpa);
    const data_skipped = try collectDataPointers(gpa, in, &cands, &rejs);
    std.mem.sort(Candidate, cands.items, {}, lessCandidate);
    for (cands.items) |c| try starts.append(gpa, .{ .va = c.va, .clue = .data_ptr, .from = c.from });

    // D-05: jump tables from relocation runs, with their entry counts.
    const runs = try tables.findRuns(gpa, in.file, in.sections, in.image_base, in.highlow_sites, in.code_va, in.code.len);
    defer gpa.free(runs);
    var tbl: std.ArrayList(Table) = .empty;
    errdefer tbl.deinit(gpa);
    for (runs) |r| {
        const va = in.image_base +% r.start;
        const t = tables.readTable(in.file, in.sections, in.image_base, in.code_va, in.code.len, va);
        try tbl.append(gpa, .{ .va = va, .entries = t.entries });
    }
    std.mem.sort(Table, tbl.items, {}, lessTable);

    // D-01 clue 4 and D-02 for relocated words inside the code that are not table entries.
    const ptrs = try tables.codeSitePointers(gpa, in.file, in.sections, in.image_base, in.highlow_sites, runs, in.code_va, in.code.len);
    defer ptrs.deinit(gpa);
    for (ptrs.candidates) |c| switch (c.kind) {
        .code_start => try starts.append(gpa, .{ .va = c.target, .clue = .data_ptr, .from = c.from }),
        .outside_text => try rejs.append(gpa, .{ .va = c.target, .from = c.from, .reason = reason_data_outside_text }),
        .outside_any_section => try rejs.append(gpa, .{ .va = c.target, .from = c.from, .reason = reason_data_outside_any }),
    };

    const starts_s = try starts.toOwnedSlice(gpa);
    errdefer gpa.free(starts_s);
    const rejs_s = try rejs.toOwnedSlice(gpa);
    errdefer gpa.free(rejs_s);
    return .{
        .starts = starts_s,
        .rejections = rejs_s,
        .tables = try tbl.toOwnedSlice(gpa),
        .reloc_skipped = data_skipped + ptrs.skipped,
    };
}

fn lessTable(_: void, a: Table, b: Table) bool {
    return a.va < b.va;
}

/// The result of one pass. Owned slices are freed with `deinit`.
const Pass = struct {
    functions: []Function,
    rejections: []Rejection,
    ambiguous: []u32,
    undecodable: u32,
    indirect_pending: u32,
    decoded: u32,
    excluded: []bool,
    data_consts: []DataConst,

    fn deinit(self: Pass, gpa: std.mem.Allocator) void {
        gpa.free(self.functions);
        gpa.free(self.rejections);
        gpa.free(self.ambiguous);
        gpa.free(self.excluded);
        gpa.free(self.data_consts);
    }

    /// True when the two passes have the same function starts and the same excluded map.
    fn sameAs(self: Pass, other: Pass) bool {
        if (self.functions.len != other.functions.len) return false;
        for (self.functions, other.functions) |a, b| {
            if (a.va != b.va) return false;
        }
        return std.mem.eql(bool, self.excluded, other.excluded);
    }
};

/// One pass. The excluded map is built from scratch: table bytes (rule a), config skip
/// ranges (rule b), and the previous pass's data constants that no code has reached
/// (rule c). Walks the static starts, the seed blocks, and the queue carried from the
/// previous pass. Block starts queued during the pass go to `queue_out`.
fn runPass(
    gpa: std.mem.Allocator,
    in: Inputs,
    st: *const Static,
    code_refs: *CodeRefs,
    prev_consts: []const DataConst,
    block_seeds: []const u32,
    queue_in: []const u32,
    queue_out: *std.ArrayList(u32),
) !Pass {
    const excluded = try gpa.alloc(bool, in.code.len);
    errdefer gpa.free(excluded);
    @memset(excluded, false);
    for (st.tables) |t| {
        markRange(excluded, in.code_va, t.va, @as(u64, t.va) + 4 * @as(u64, t.entries));
    }
    for (in.skip_ranges) |r| markRange(excluded, in.code_va, r.start, r.end);
    for (prev_consts) |c| {
        if (code_refs.contains(c.va)) continue;
        markRange(excluded, in.code_va, c.va, @as(u64, c.va) + @as(u64, c.len));
    }

    var w = try Walker.init(gpa, in.code, in.code_va, excluded, code_refs);
    defer w.deinit();
    for (st.starts) |s| try w.addStart(s.va, s.clue, s.from);
    try w.drainPending();
    for (block_seeds) |va| try w.walkQueued(va);
    for (queue_in) |va| try w.walkQueued(va);
    try w.drainPending();
    try queue_out.appendSlice(gpa, w.queued.items);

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

    var amb: std.ArrayList(u32) = .empty;
    errdefer amb.deinit(gpa);
    var ait = w.ambiguous.keyIterator();
    while (ait.next()) |k| try amb.append(gpa, k.*);
    std.mem.sort(u32, amb.items, {}, lessAsc);

    const data_consts = try w.data_consts.toOwnedSlice(gpa);
    errdefer gpa.free(data_consts);

    return .{
        .functions = try functions.toOwnedSlice(gpa),
        .rejections = rejections,
        .ambiguous = try amb.toOwnedSlice(gpa),
        .undecodable = w.undecodable,
        .indirect_pending = w.indirect_pending,
        .decoded = w.decoded,
        .excluded = excluded,
        .data_consts = data_consts,
    };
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
    return discoverSeeded(gpa, in, &.{});
}

/// `discover`, with block starts queued before the first pass. Tests use it to exercise
/// the queue; plan 04 queues table entries the same way.
fn discoverSeeded(gpa: std.mem.Allocator, in: Inputs, block_seeds: []const u32) !Analysis {
    if (codeOffset(in.entry_va, in.code_va, in.code.len) == null) return error.EntryOutsideCode;

    const st = try buildStatic(gpa, in);
    defer st.deinit(gpa);

    var code_refs = CodeRefs.init(gpa);
    defer code_refs.deinit();

    var queue: std.ArrayList(u32) = .empty;
    defer queue.deinit(gpa);

    var prev: ?Pass = null;
    defer if (prev) |p| p.deinit(gpa);

    var passes: u32 = 0;
    var converged = false;
    while (passes < max_exclusion_passes) {
        passes += 1;
        // The queue this pass drains is the previous pass's output.
        const q_in = try queue.toOwnedSlice(gpa);
        defer gpa.free(q_in);
        const prev_consts: []const DataConst = if (prev) |p| p.data_consts else &.{};
        const cur = try runPass(gpa, in, &st, &code_refs, prev_consts, block_seeds, q_in, &queue);
        const same = if (prev) |p| p.sameAs(cur) else false;
        if (prev) |p| p.deinit(gpa);
        prev = cur;
        // Convergence needs the same starts and map as the pass before, and no queued work.
        if (same and queue.items.len == 0) {
            converged = true;
            break;
        }
    }

    const last = prev.?;
    prev = null;
    var excluded_count: u32 = 0;
    for (last.excluded) |b| {
        if (b) excluded_count += 1;
    }
    gpa.free(last.excluded);
    gpa.free(last.data_consts);

    const all_rej = try gpa.alloc(Rejection, st.rejections.len + last.rejections.len);
    errdefer gpa.free(all_rej);
    @memcpy(all_rej[0..st.rejections.len], st.rejections);
    @memcpy(all_rej[st.rejections.len..], last.rejections);
    gpa.free(last.rejections);
    std.mem.sort(Rejection, all_rej, {}, lessRejection);

    const tbl = try gpa.dupe(Table, st.tables);

    return .{
        .functions = last.functions,
        .rejections = all_rej,
        .tables = tbl,
        .ambiguous = last.ambiguous,
        .undecodable = last.undecodable,
        .indirect_pending = last.indirect_pending,
        .reloc_skipped = st.reloc_skipped,
        .skip_ranges = in.skip_ranges,
        .decoded = last.decoded,
        .excluded_count = excluded_count,
        .passes = passes,
        .converged = converged,
        .unresolved_queued = if (converged) 0 else @as(u32, @intCast(queue.items.len)),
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
    const excluded = [_]bool{false};
    inline for ([_]bool{ true, false }) |entry_first| {
        var refs = CodeRefs.init(gpa);
        defer refs.deinit();
        var w = try Walker.init(gpa, &code, 0x00401000, &excluded, &refs);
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

// --- excluded bytes, tables and passes (plan 03-03) ----------------------------

/// A PE image whose `.text` (RVA 0x1000, file 0x400) holds `code`, with a HIGHLOW site
/// at each offset in `site_offs` (page 0x1000). The caller frees the image.
fn codeImage(gpa: std.mem.Allocator, code: []const u8, site_offs: []const u16) ![]u8 {
    const block_len: u32 = @intCast(8 + 2 * site_offs.len);
    const bytes = try relocs.relocImage(gpa, block_len, .{ .rva = 0x7000, .size = block_len });
    relocs.put32(bytes, 0x6400, 0x1000);
    relocs.put32(bytes, 0x6404, block_len);
    for (site_offs, 0..) |off, i| relocs.put16(bytes, 0x6408 + 2 * i, 0x3000 | off);
    @memcpy(bytes[0x400 .. 0x400 + code.len], code);
    return bytes;
}

/// Discovery over the `.text` of a `codeImage`: the code, sites and sections come from the image.
fn runCodeImage(gpa: std.mem.Allocator, bytes: []const u8, code_len: usize, entry_va: u32) !Analysis {
    const layout = try relocs.layoutOf(gpa, bytes);
    defer layout.deinit(gpa);
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    return discover(gpa, .{
        .code = bytes[0x400 .. 0x400 + code_len],
        .code_va = base + 0x1000,
        .image_base = base,
        .entry_va = entry_va,
        .file = bytes,
        .sections = layout.sections,
        .highlow_sites = sites,
    });
}

test "discover (C1): a table in .text is reported with its entry count and its bytes are not decoded" {
    const gpa = testing.allocator;
    // 0: jmp short to 0x20. 0x10..0x1f: four words storing 0x401020. 0x20: ret.
    var code: [0x40]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xeb;
    code[1] = 0x1e;
    code[0x20] = 0xc3;
    for (0..4) |i| std.mem.writeInt(u32, code[0x10 + 4 * i ..][0..4], base + 0x1020, .little);

    const bytes = try codeImage(gpa, &code, &.{ 0x10, 0x14, 0x18, 0x1c });
    defer gpa.free(bytes);
    var a = try runCodeImage(gpa, bytes, code.len, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(Clue.entry, a.functions[0].clue);
    try testing.expectEqual(@as(usize, 1), a.tables.len);
    try testing.expectEqual(base + 0x1010, a.tables[0].va);
    try testing.expectEqual(@as(u32, 4), a.tables[0].entries);
    try testing.expectEqual(@as(usize, 0), a.ambiguous.len);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
}

test "discover (C3): an instruction that straddles an excluded byte is ambiguous and not kept" {
    const gpa = testing.allocator;
    // 0: mov eax, imm32 (5 bytes; offset 2 is excluded by a skip range), 5: ret.
    const code = [_]u8{ 0xb8, 0x01, 0x02, 0x03, 0x04, 0xc3 };
    const skip = [_]config.Range{.{ .start = base + 0x1002, .end = base + 0x1003 }};
    var a = try discover(gpa, .{
        .code = &code,
        .code_va = base + 0x1000,
        .image_base = base,
        .entry_va = base + 0x1000,
        .skip_ranges = &skip,
    });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 0), a.functions[0].size());
    try testing.expectEqual(@as(u32, 0), a.decoded);
    try testing.expectEqual(@as(usize, 1), a.ambiguous.len);
    try testing.expectEqual(base + 0x1000, a.ambiguous[0]);
    try testing.expectEqual(@as(u32, 1), a.excluded_count);
}

test "discover (C5): a relocated code-section word that stores a code address starts a data_ptr function" {
    const gpa = testing.allocator;
    // 0: ret (entry), 0x10: ret (the target), 0x20: a relocated word storing 0x401010.
    var code: [0x24]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xc3;
    code[0x10] = 0xc3;
    std.mem.writeInt(u32, code[0x20..0x24], base + 0x1010, .little);

    const bytes = try codeImage(gpa, &code, &.{0x20});
    defer gpa.free(bytes);
    var a = try runCodeImage(gpa, bytes, code.len, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(base + 0x1010, a.functions[1].va);
    try testing.expectEqual(Clue.data_ptr, a.functions[1].clue);
    try testing.expectEqual(base + 0x1020, a.functions[1].from);
    try testing.expectEqual(@as(usize, 0), a.tables.len);
    try testing.expectEqual(@as(usize, 0), a.rejections.len);
}

test "discover (C6): a block that starts on an excluded byte is ambiguous and not decoded" {
    const gpa = testing.allocator;
    // 0: jmp short +2 (to offset 4), 2: nop, 3: nop, 4: ret. Offset 4 is excluded.
    const code = [_]u8{ 0xeb, 0x02, 0x90, 0x90, 0xc3 };
    const skip = [_]config.Range{.{ .start = base + 0x1004, .end = base + 0x1005 }};
    var a = try discover(gpa, .{
        .code = &code,
        .code_va = base + 0x1000,
        .image_base = base,
        .entry_va = base + 0x1000,
        .skip_ranges = &skip,
    });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 1), a.decoded);
    try testing.expectEqual(@as(usize, 1), a.ambiguous.len);
    try testing.expectEqual(base + 0x1004, a.ambiguous[0]);
}

test "discover (D2): a data constant that no code reaches is excluded, not decoded" {
    const gpa = testing.allocator;
    // 0: fld dword ptr [0x00401010] (6 bytes), 6: ret. 0x10: a float constant 1.0, unreached.
    var code: [0x14]u8 = undefined;
    @memset(&code, 0x90);
    @memcpy(code[0..6], &[_]u8{ 0xd9, 0x05, 0x10, 0x10, 0x40, 0x00 });
    code[6] = 0xc3;
    std.mem.writeInt(u32, code[0x10..0x14], 0x3f800000, .little);

    var a = try discover(gpa, .{ .code = &code, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 4), a.excluded_count);
    try testing.expectEqual(@as(usize, 0), a.ambiguous.len);
    try testing.expect(a.converged);
}

test "discover (D4): a data constant that a call also reaches stays code" {
    const gpa = testing.allocator;
    // 0: call +0x0b (to 0x10), 5: fld dword ptr [0x00401010], 11: ret, 0x10: ret.
    var code: [0x11]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xe8;
    @memcpy(code[1..5], &[_]u8{ 0x0b, 0x00, 0x00, 0x00 });
    @memcpy(code[5..11], &[_]u8{ 0xd9, 0x05, 0x10, 0x10, 0x40, 0x00 });
    code[11] = 0xc3;
    code[0x10] = 0xc3;

    var a = try discover(gpa, .{ .code = &code, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 });
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(base + 0x1010, a.functions[1].va);
    try testing.expectEqual(Clue.call, a.functions[1].clue);
    try testing.expectEqual(@as(u32, 0), a.excluded_count);
    try testing.expectEqual(@as(usize, 0), a.ambiguous.len);
}

test "discover (D7): a queued block start is decoded before the fixpoint stops" {
    const gpa = testing.allocator;
    // 0: ret (entry), 8: ret, reached only through the queue.
    var code: [0x9]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xc3;
    code[8] = 0xc3;

    var a = try discoverSeeded(gpa, .{ .code = &code, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 }, &.{base + 0x1008});
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(u32, 2), a.decoded);
    try testing.expect(a.converged);
    try testing.expectEqual(@as(u32, 0), a.unresolved_queued);
}
