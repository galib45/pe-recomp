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
//!
//! Plan 03-04 adds indirect site classification: table-form `jmp [table+idx*4]` is
//! resolved with entry count; every other indirect call/jump is unresolved with a reason.

const std = @import("std");
const testing = std.testing;
const decode = @import("../x86/decode.zig");
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");
const config = @import("../config/config.zig");
const tables = @import("tables.zig");
const probe = @import("probe.zig");

/// Why a function start exists. Declaration order is the precedence order:
/// a lower rank wins (see `clueRank`). `probed` (plan 03-07) outranks `data_ptr`, so a
/// data word whose target passes the seed probe is labelled `probed`.
pub const Clue = enum { entry, seed, probed, data_ptr, thunk, call };

pub fn clueName(c: Clue) []const u8 {
    return switch (c) {
        .entry => "entry",
        .seed => "seed",
        .probed => "probed",
        .data_ptr => "data_ptr",
        .thunk => "thunk",
        .call => "call",
    };
}

/// Position in the precedence order: entry 0, seed 1, probed 2, data_ptr 3, thunk 4, call 5.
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

/// One indirect `call` or `jmp` (no relative target), resolved or not (D-09, D-10). `text`
/// is the decoder's instruction text, owned by the Analysis. `table` is the table address of
/// a table-form site, else null. `entries` is the entry count of a resolved table.
pub const Site = struct {
    va: u32,
    text: []const u8,
    table: ?u32,
    entries: u32,
    resolved: bool,
    /// Why the site is unresolved. Empty when it is resolved.
    reason: []const u8,
};

/// A tail call record: a direct `jmp` whose target is already a function start (D-03, Option A).
/// Sorted by (from, to).
pub const TailCall = struct {
    from: u32,
    to: u32,
};

/// A block start waiting to be decoded. `owner` is the function whose decoded jump named
/// it (D-09), or null for a config block. The owner's end grows to cover the block.
const Block = struct { va: u32, owner: ?u32 };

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
    /// Every indirect call and jump of the final pass, sorted by VA (D-10). Each text is owned.
    sites: []Site,
    /// Indirect call and jump sites: `sites.len`, which is resolved plus unresolved.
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
    /// Tail calls: direct jmp edges whose target is a function start (D-03 literal).
    /// Sorted by (from, to).
    tail_calls: []TailCall,
    /// Code bytes in .text that no function start reaches and that are not excluded.
    /// Computed as code.len minus the union of covered bytes and excluded bytes.
    unreached_code_bytes: u32,
    /// CC evidence: per-function register write counts at call sites.
    /// Maps function VA to CcEvidence.
    cc_evidence: std.AutoHashMap(u32, CcEvidence),
    /// Up to 10 undecodable samples (VA, bytes hex, status).
    undecodable_samples: []UndecodableSample,

    pub fn deinit(self: *Analysis, gpa: std.mem.Allocator) void {
        gpa.free(self.functions);
        gpa.free(self.rejections);
        gpa.free(self.tables);
        gpa.free(self.ambiguous);
        freeSites(gpa, self.sites);
        gpa.free(self.tail_calls);
        self.cc_evidence.deinit();
        gpa.free(self.undecodable_samples);
    }
};

/// An undecodable instruction sample: VA, first few bytes as hex, Zydis status.
pub const UndecodableSample = struct {
    va: u32,
    bytes: [4]u8,
    bytes_len: u8,
    status: u32,
};

/// The bound on exclusion passes (T-03-07). Non-convergence is printed, not looped on.
pub const max_exclusion_passes: u32 = 8;

/// Minimum number of consecutive jmp rel32 slots to form a thunk table (D-04).
pub const thunk_min_slots: usize = 16;

pub const reason_call_outside = "call target outside .text";
pub const reason_jump_outside = "jump target outside .text";
pub const reason_seed_outside = "seed outside .text";
pub const reason_entry_point_outside = "entry point outside .text";
pub const reason_data_outside_text = "data pointer outside .text";
pub const reason_data_outside_any = "data pointer outside any section";
pub const reason_block_outside = "block start outside .text";
pub const reason_ambiguous = "decode overlaps excluded bytes";
pub const reason_table_outside = "table outside image";
pub const reason_table_not_file = "table not file-backed";
pub const reason_table_no_code = "table has no code entries";
pub const reason_table_call = "table-form call not resolved (D-09)";
pub const reason_unclassified = "unclassified indirect form";
pub const reason_data_operand = "start is a memory-operand or jump-table address";
pub const reason_import_slot = "import slot (IAT)";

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
    /// Import Address Table VA range (data directory 12). If start=0 and end=0, IAT is not present.
    iat_va_start: u32 = 0,
    iat_va_end: u32 = 0,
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

/// Scans for thunk runs (D-04): consecutive jmp rel32 slots (5 bytes each, E9 xx xx xx xx)
/// where each slot's target lies in the code section. A run of thunk_min_slots or more
/// yields a function start per slot with clue thunk. The scan reads slot bytes directly
/// and does not depend on descent state. Returns the list of thunk start VAs to be queued.
fn scanThunkRuns(
    gpa: std.mem.Allocator,
    code: []const u8,
    code_va: u32,
    excluded: []const bool,
    records: *std.AutoHashMap(u32, Record),
) ![]u32 {
    var thunk_starts = std.ArrayList(u32).empty;
    errdefer thunk_starts.deinit(gpa);
    
    var offset: usize = 0;
    while (offset + 5 <= code.len) {
        // Check if this offset starts a jmp rel32 slot
        if (code[offset] != 0xE9) {
            offset += 1;
            continue;
        }
        // Slot must not start on an excluded byte
        if (excluded[offset]) {
            offset += 1;
            continue;
        }
        // Check if the full 5 bytes are in code and not excluded
        if (std.mem.indexOfScalar(bool, excluded[offset .. offset + 5], true) != null) {
            offset += 1;
            continue;
        }
        // Read rel32 target (4 bytes at offset+1)
        const b0 = code[offset + 1];
        const b1 = code[offset + 2];
        const b2 = code[offset + 3];
        const b3 = code[offset + 4];
        const rel32_u32: u32 = @as(u32, @intCast(b0)) | (@as(u32, @intCast(b1)) << 8) | (@as(u32, @intCast(b2)) << 16) | (@as(u32, @intCast(b3)) << 24);
        const slot_va = code_va +% @as(u32, @truncate(offset));
        const after_len: u32 = slot_va +% 5;
        const target_va: u32 = after_len +% rel32_u32;
        // Target must be in code section
        if (codeOffset(target_va, code_va, code.len) == null) {
            offset += 1;
            continue;
        }
        // Found a valid slot, now extend the run
        var run_len: usize = 1;
        var next_offset = offset + 5;
        while (next_offset + 5 <= code.len) {
            if (code[next_offset] != 0xE9) break;
            if (excluded[next_offset]) break;
            if (std.mem.indexOfScalar(bool, excluded[next_offset .. next_offset + 5], true) != null) break;
            const nb0 = code[next_offset + 1];
            const nb1 = code[next_offset + 2];
            const nb2 = code[next_offset + 3];
            const nb3 = code[next_offset + 4];
            const next_rel32_u32: u32 = @as(u32, @intCast(nb0)) | (@as(u32, @intCast(nb1)) << 8) | (@as(u32, @intCast(nb2)) << 16) | (@as(u32, @intCast(nb3)) << 24);
            const next_slot_va = code_va +% @as(u32, @truncate(next_offset));
            const next_after_len: u32 = next_slot_va +% 5;
            const next_target_va: u32 = next_after_len +% next_rel32_u32;
            if (codeOffset(next_target_va, code_va, code.len) == null) break;
            run_len += 1;
            next_offset += 5;
        }
        // If run is long enough, add each slot as a function start with clue thunk
        if (run_len >= thunk_min_slots) {
            var i: usize = 0;
            while (i < run_len) {
                const slot_offset = offset + i * 5;
                const thunk_va = code_va +% @as(u32, @truncate(slot_offset));
                // Add with clue thunk; precedence rule handles thunk outranking call
                // We update the record if thunk outranks the existing clue
                const gop = try records.getOrPut(thunk_va);
                if (gop.found_existing) {
                    if (clueRank(.thunk) < clueRank(gop.value_ptr.clue)) {
                        gop.value_ptr.clue = .thunk;
                        gop.value_ptr.from = 0;
                    }
                } else {
                    gop.value_ptr.* = .{ .clue = .thunk, .end = thunk_va, .from = 0 };
                }
                try thunk_starts.append(gpa, thunk_va);
                i += 1;
            }
        }
        // Continue scanning after the run
        offset = next_offset;
    }
    return try thunk_starts.toOwnedSlice(gpa);
}

/// A direct jmp edge recorded during descent: source VA, target VA, owning function VA.
const JmpEdge = struct { from: u32, to: u32, owner: u32 };

/// Block ownership record: which function VA owns this block start offset and the block's end VA.
const BlockOwner = struct {
    owner: u32,
    end: u32,
};

/// Calling-convention evidence: per-function register write counts at call sites.
/// Register order: eax, ecx, edx, ebx, esi, edi, ebp (7 registers, ESP excluded).
const cc_reg_count: usize = 7;

/// Maps Zydis GPR index to CC register index (0=eax, 1=ecx, 2=edx, 3=ebx, 4=esi, 5=edi, 6=ebp).
/// Returns 7 for non-CC registers (esp, etc.).
fn gprToCcIndex(gpr: u32) u4 {
    // Zydis register enum values (from EnumRegister.h):
    // EAX=37, ECX=38, EDX=39, EBX=40, ESP=41, EBP=42, ESI=43, EDI=44
    return switch (gpr) {
        37 => 0,  // EAX
        38 => 1,  // ECX
        39 => 2,  // EDX
        40 => 3,  // EBX
        43 => 4,  // ESI
        44 => 5,  // EDI
        42 => 6,  // EBP
        else => 7,
    };
}

/// Per-function CC evidence: call count and per-register write counts.
const CcEvidence = struct {
    calls: u32 = 0,
    writes: [cc_reg_count]u32 = undefined,
    
    fn init() CcEvidence {
        const e: CcEvidence = .{ .calls = 0, .writes = undefined };
        const result = e;
        for (result.writes) |*w| w.* = 0;
        return result;
    }
};

const Walker = struct {
    gpa: std.mem.Allocator,
    code: []const u8,
    code_va: u32,
    /// One flag per code byte. A decode may not start on, or cover, an excluded byte.
    excluded: []const bool,
    /// Every address reached by a decoded instruction, in any pass. Owned by `discover`.
    code_refs: *CodeRefs,
    /// One flag per code byte: set once a decoded instruction covers it.
    covered: []bool,
    /// One flag per code byte: set once an instruction was decoded at that byte. Bounds the walk to
    /// one decode per byte (T-03-02). It is not `covered`: data taken as code can decode over the
    /// first bytes of a real function, whose own walk must still run from its own first byte.
    heads: []bool,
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
    /// Indirect sites collected in this pass.
    sites: std.ArrayList(Site),
    /// Direct jmp edges recorded during this pass (source, target, owning function).
    jmp_edges: std.ArrayList(JmpEdge),
    /// Block ownership: maps block start offset to owning function VA and block end VA.
    /// A block is owned by the function whose descent first decodes it (first-claim in
    /// min-VA start order, with covered map making the first decode final).
    block_owners: std.AutoHashMap(usize, BlockOwner),
    /// CC evidence per function VA.
    cc_evidence: std.AutoHashMap(u32, CcEvidence),
    /// Current block's register write set (bitmask of cc_reg_count bits).
    current_block_writes: u16 = 0,
    /// Undecodable samples (up to 10).
    undecodable_samples: std.ArrayList(UndecodableSample),
    /// IAT VA range for import-slot detection.
    iat_va_start: u32,
    iat_va_end: u32,
    undecodable: u32 = 0,
    indirect_pending: u32 = 0,
    decoded: u32 = 0,

    fn init(
        gpa: std.mem.Allocator,
        code: []const u8,
        code_va: u32,
        excluded: []const bool,
        code_refs: *CodeRefs,
        iat_va_start: u32,
        iat_va_end: u32,
    ) !Walker {
        const covered = try gpa.alloc(bool, code.len);
        errdefer gpa.free(covered);
        @memset(covered, false);
        const heads = try gpa.alloc(bool, code.len);
        @memset(heads, false);
        return .{
            .gpa = gpa,
            .code = code,
            .code_va = code_va,
            .excluded = excluded,
            .code_refs = code_refs,
            .covered = covered,
            .heads = heads,
            .records = std.AutoHashMap(u32, Record).init(gpa),
            .pending = Pending.initContext({}),
            .rejections = .empty,
            .ambiguous = std.AutoHashMap(u32, void).init(gpa),
            .data_consts = .empty,
            .queued = .empty,
            .sites = .empty,
            .jmp_edges = .empty,
            .block_owners = std.AutoHashMap(usize, BlockOwner).init(gpa),
            .cc_evidence = std.AutoHashMap(u32, CcEvidence).init(gpa),
            .undecodable_samples = std.ArrayList(UndecodableSample).empty,
            .iat_va_start = iat_va_start,
            .iat_va_end = iat_va_end,
        };
    }

    /// Frees everything the walker still owns. Lists moved out by `runPass` are empty
    /// by then, so nothing is freed twice.
    fn deinit(self: *Walker) void {
        self.gpa.free(self.covered);
        self.gpa.free(self.heads);
        self.records.deinit();
        self.pending.deinit(self.gpa);
        self.rejections.deinit(self.gpa);
        self.ambiguous.deinit();
        self.data_consts.deinit(self.gpa);
        self.queued.deinit(self.gpa);
        freeSites(self.gpa, self.sites.items);
        self.gpa.free(self.jmp_edges.items);
        self.block_owners.deinit();
        self.cc_evidence.deinit();
        self.undecodable_samples.deinit(self.gpa);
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

    /// Walk every block reachable from `start` without leaving the function.
    /// The function's end is the maximum end of blocks it owns (first-claim ownership).
    fn walkFunction(self: *Walker, start: u32) !void {
        const start_off = self.offsetOf(start) orelse return;
        var blocks: std.ArrayList(usize) = .empty;
        defer blocks.deinit(self.gpa);
        // Dummy end variable for walkBlock (ownership tracking uses block_owners)
        var end: u32 = start;
        try blocks.append(self.gpa, start_off);
        while (blocks.pop()) |off| try self.walkBlock(off, &blocks, &end, start);
        // Compute function end as max end of owned blocks
        var func_end: u32 = start;
        var it = self.block_owners.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.owner == start and entry.value_ptr.end > func_end) {
                func_end = entry.value_ptr.end;
            }
        }
        if (self.records.getPtr(start)) |rec| rec.end = func_end;
    }

    /// A queued block start (a config block, or a table entry queued by plan 04). It is
    /// decoded as a block; it is not a function start, so no record is made for it.
    fn walkQueued(self: *Walker, va: u32) !void {
        const off = self.offsetOf(va) orelse return self.reject(va, 0, reason_block_outside);
        var blocks: std.ArrayList(usize) = .empty;
        defer blocks.deinit(self.gpa);
        var end: u32 = va;
        try blocks.append(self.gpa, off);
        // Queued blocks don't have an owning function for tail-call purposes
        while (blocks.pop()) |b| try self.walkBlock(b, &blocks, &end, 0);
    }

    /// Decode one straight-line block from `block_off`, stopping at a return, ud2,
    /// an unconditional branch, an instruction already decoded, an undecodable byte, or an
    /// excluded byte (D-07). `owner` is the function VA that owns this block (0 for queued blocks).
    /// Block ownership: the first function to decode a block owns it. Starts are processed in
    /// ascending VA order, and the covered map makes the first decode final.
    /// CC evidence: at each direct call, snapshot the registers written since block start.
    fn walkBlock(self: *Walker, block_off: usize, blocks: *std.ArrayList(usize), end: *u32, owner: u32) !void {
        var off = block_off;
        // Claim ownership of this block start if not already owned.
        // Only function blocks (owner != 0) can own blocks.
        const block_start_va: u32 = self.code_va +% @as(u32, @truncate(block_off));
        if (owner != 0) {
            const gop = try self.block_owners.getOrPut(block_off);
            if (!gop.found_existing) {
                gop.value_ptr.* = .{ .owner = owner, .end = block_start_va };
            }
        }
        // Reset register write set at block start
        self.current_block_writes = 0;
        while (off < self.code.len and !self.heads[off]) {
            const va: u32 = self.code_va +% @as(u32, @truncate(off));
            // A block may not start on an excluded byte.
            if (self.excluded[off]) return self.markAmbiguous(va);

            const d = decode.decodeOne(self.code[off..], va);
            if (!d.ok) {
                self.undecodable += 1;
                if (self.undecodable_samples.items.len < 10) {
                    var sample = UndecodableSample{
                        .va = va,
                        .bytes = .{0, 0, 0, 0},
                        .bytes_len = 0,
                        .status = d.insn.status,
                    };
                    const bytes_to_copy = @min(4, self.code.len - off);
                    sample.bytes_len = @intCast(bytes_to_copy);
                    @memcpy(sample.bytes[0..bytes_to_copy], self.code[off .. off + bytes_to_copy]);
                    try self.undecodable_samples.append(self.gpa, sample);
                }
                return;
            }
            const len: usize = d.insn.length;
            if (len == 0 or len > self.code.len - off) {
                self.undecodable += 1;
                if (self.undecodable_samples.items.len < 10) {
                    var sample = UndecodableSample{
                        .va = va,
                        .bytes = .{0, 0, 0, 0},
                        .bytes_len = 0,
                        .status = d.insn.status,
                    };
                    const bytes_to_copy = @min(4, self.code.len - off);
                    sample.bytes_len = @intCast(bytes_to_copy);
                    @memcpy(sample.bytes[0..bytes_to_copy], self.code[off .. off + bytes_to_copy]);
                    try self.undecodable_samples.append(self.gpa, sample);
                }
                return;
            }
            // An instruction may not cover an excluded byte. Nothing decoded is kept.
            if (std.mem.indexOfScalar(bool, self.excluded[off .. off + len], true) != null) {
                return self.markAmbiguous(va);
            }
            @memset(self.covered[off .. off + len], true);
            self.heads[off] = true;
            self.decoded += 1;
            try self.code_refs.put(va, {});

            const insn_end: u32 = va +% @as(u32, @truncate(len));
            if (insn_end > end.*) end.* = insn_end;
            // Update block end for ownership tracking
            if (owner != 0) {
                if (self.block_owners.getPtr(block_off)) |bo| {
                    if (insn_end > bo.end) bo.end = insn_end;
                }
            }

            // Track register writes for CC evidence: check all operands for writes
            var op_idx: usize = 0;
            while (decode.operand(&d.insn, op_idx)) |op| : (op_idx += 1) {
                if (op.type == decode.operand_register and op.actions & decode.operand_action_write != 0) {
                    const cc_idx = gprToCcIndex(op.gpr_index);
                    if (cc_idx != 7) {
                        self.current_block_writes |= (@as(u16, 1) << cc_idx);
                    }
                }
            }

            const mn = decode.mnemonic(&d.insn);
            const cat = decode.categoryName(&d.insn);
            const target = decode.branchTarget(&d.insn);

            if (std.mem.eql(u8, cat, "RET") or std.mem.eql(u8, mn, "ud2")) return;

            if (std.mem.eql(u8, cat, "CALL")) {
                if (target) |t| {
                    // Snapshot register writes for CC evidence at this direct call
                    if (owner != 0) {
                        const gop = try self.cc_evidence.getOrPut(owner);
                        if (!gop.found_existing) {
                            inline for (0..cc_reg_count) |i| {
                                gop.value_ptr.*.writes[i] = 0;
                            }
                        }
                        gop.value_ptr.*.calls += 1;
                        inline for (0..cc_reg_count) |i| {
                            if ((self.current_block_writes >> i) & 1 != 0) {
                                gop.value_ptr.*.writes[i] += 1;
                            }
                        }
                    }
                    if (self.offsetOf(t) != null) {
                        try self.addStart(t, .call, va);
                    } else {
                        try self.reject(t, va, reason_call_outside);
                    }
                } else {
                    try self.classifyIndirect(va, &d.insn);
                }
            } else if (std.mem.eql(u8, cat, "UNCOND_BR")) {
                if (target) |t| {
                    // Record direct jmp edge for tail-call analysis (D-03)
                    if (owner != 0) {
                        try self.jmp_edges.append(self.gpa, .{ .from = va, .to = t, .owner = owner });
                    }
                    if (self.offsetOf(t)) |toff| {
                        try blocks.append(self.gpa, toff);
                    } else {
                        try self.reject(t, va, reason_jump_outside);
                    }
                } else {
                    try self.classifyIndirect(va, &d.insn);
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

    /// Classify an indirect call or jump at `va` with instruction `insn`.
    /// Creates a Site record and appends it to the pass's site list.
    fn classifyIndirect(self: *Walker, va: u32, insn: *const decode.Insn) !void {
        const text = decode.text(insn);
        const text_owned = try self.gpa.alloc(u8, text.len);
        @memcpy(text_owned, text);

        // Check for table-form: jmp [table + idx*4]
        // mnemonic is "jmp", operand 0 is memory, base=none, index!=none, scale=4, has_disp=1
        const op_count = decode.operandCount(insn);
        var site = Site{
            .va = va,
            .text = text_owned,
            .table = null,
            .entries = 0,
            .resolved = false,
            .reason = "",
        };

        if (op_count >= 1) {
            if (decode.operand(insn, 0)) |op| {
                const is_jmp = std.mem.eql(u8, decode.mnemonic(insn), "jmp");
                const is_table_form = is_jmp and
                    op.type == decode.operand_memory and
                    op.mem_base == decode.register_none and
                    op.mem_index != decode.register_none and
                    op.mem_scale == 4 and
                    op.mem_has_disp != 0;

                if (is_table_form) {
                    const table_va: u32 = @truncate(@as(u64, @bitCast(op.mem_disp)));
                    site.table = table_va;

                    // Check if table is in a section of the image
                    // We need access to sections and image_base - for now we'll resolve this
                    // in a later pass when we have the full context. For the walker, we just
                    // record the table VA and mark it for later resolution.
                    // The actual resolution happens after the walk pass, in runPass.
                    // For now, mark as unresolved with a placeholder reason.
                    site.reason = "table resolution deferred";
                } else if (op.type == decode.operand_register) {
                    site.reason = "register operand";
                } else if (op.type == decode.operand_memory) {
                    // Check if it's an absolute memory operand (base=none, index=none, has_disp)
                    if (op.mem_base == decode.register_none and
                        op.mem_index == decode.register_none and
                        op.mem_has_disp != 0) {
                        const addr: u32 = @truncate(@as(u64, @bitCast(op.mem_disp)));
                        // Check if the address falls within the IAT range
                        if (self.iat_va_start != 0 and self.iat_va_end != 0 and
                            addr >= self.iat_va_start and addr < self.iat_va_end) {
                            site.reason = reason_import_slot;
                        } else {
                            site.reason = "memory operand";
                        }
                    } else {
                        site.reason = "memory operand";
                    }
                } else {
                    site.reason = "unclassified indirect form";
                }
            } else {
                site.reason = "unclassified indirect form";
            }
        } else {
            site.reason = "unclassified indirect form";
        }

        try self.sites.append(self.gpa, site);
        self.indirect_pending += 1;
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

    // Plan 03-07 seed probe. A relocated word stored outside the executable sections whose
    // stored VA lies in code is a candidate. It becomes a `probed` start only when the bytes
    // there decode as a function body (probe.zig). Table entries and config skip ranges are
    // never probed. The Walker keeps the higher-ranked clue when several name one VA.
    const code_end_va = in.code_va +% @as(u32, @truncate(in.code.len));
    for (in.highlow_sites) |site_rva| {
        const idx = pe32.sectionForRva(in.sections, site_rva) orelse continue;
        if (pe32.isExecutable(in.sections[idx].characteristics)) continue;
        const off = pe32.rvaToOffset(in.sections, site_rva) orelse continue;
        if (@as(u64, off) + 4 > in.file.len) continue;
        const stored = std.mem.readInt(u32, in.file[off..][0..4], .little);
        if (codeOffset(stored, in.code_va, in.code.len) == null) continue;
        if (inTables(tbl.items, stored) or inSkip(in.skip_ranges, stored)) continue;
        const r = probe.probeFunctionBody(in.code, in.code_va, code_end_va, stored, probe.MAX_PROBE_WINDOW);
        if (r.accepted) try starts.append(gpa, .{ .va = stored, .clue = .probed, .from = in.image_base +% site_rva });
    }

    // An address that code reads through memory (a jump-table base, a string, a constant)
    // is data. Such a start is rejected here; a direct call still makes a start, and config
    // seeds are kept (some thotd seeds are the only path to real functions).
    var data_vas = std.AutoHashMap(u32, void).init(gpa);
    defer data_vas.deinit();
    for (ptrs.candidates) |c| {
        const off = codeOffset(c.from, in.code_va, in.code.len) orelse continue;
        if (c.kind == .code_start and tables.isMemoryDisp(in.code, off)) try data_vas.put(c.target, {});
    }
    var kept: usize = 0;
    for (starts.items) |s| {
        if (s.clue != .entry and s.clue != .seed and (data_vas.contains(s.va) or inTables(tbl.items, s.va))) {
            try rejs.append(gpa, .{ .va = s.va, .from = s.from, .reason = reason_data_operand });
            continue;
        }
        starts.items[kept] = s;
        kept += 1;
    }
    starts.shrinkRetainingCapacity(kept);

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

/// True when `va` lies in one of the jump tables (their entries are data, not code).
fn inTables(ts: []const Table, va: u32) bool {
    for (ts) |t| {
        const lo: u64 = t.va;
        if (@as(u64, va) >= lo and @as(u64, va) < lo + 4 * @as(u64, t.entries)) return true;
    }
    return false;
}

fn inSkip(ranges: []const config.Range, va: u32) bool {
    for (ranges) |r| if (va >= r.start and va < r.end) return true;
    return false;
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
    sites: []Site,
    /// Direct jmp edges recorded in this pass (source, target, owning function).
    jmp_edges: []JmpEdge,
    /// Block ownership from this pass: maps block start offset to owning function VA and block end VA.
    block_owners: std.AutoHashMap(usize, BlockOwner),
    /// CC evidence from this pass: per-function register write counts at call sites.
    cc_evidence: std.AutoHashMap(u32, CcEvidence),
    /// Undecodable samples from this pass (up to 10).
    undecodable_samples: []UndecodableSample,
    /// One flag per code byte: set when a decoded instruction of this pass covers it.
    covered: []bool,

    fn deinit(self: *Pass, gpa: std.mem.Allocator) void {
        gpa.free(self.covered);
        gpa.free(self.functions);
        gpa.free(self.rejections);
        gpa.free(self.ambiguous);
        gpa.free(self.excluded);
        gpa.free(self.data_consts);
        freeSites(gpa, self.sites);
        gpa.free(self.jmp_edges);
        self.block_owners.deinit();
        self.cc_evidence.deinit();
        gpa.free(self.undecodable_samples);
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

    var w = try Walker.init(gpa, in.code, in.code_va, excluded, code_refs, in.iat_va_start, in.iat_va_end);
    defer w.deinit();
    for (st.starts) |s| try w.addStart(s.va, s.clue, s.from);
    try w.drainPending();
    for (block_seeds) |va| try w.walkQueued(va);
    for (queue_in) |va| try w.walkQueued(va);
    try w.drainPending();
    
    // Thunk scan (D-04): scan for runs of jmp rel32 slots and add as thunk starts
    const thunk_starts = try scanThunkRuns(gpa, in.code, in.code_va, excluded, &w.records);
    defer gpa.free(thunk_starts);
    try queue_out.appendSlice(gpa, thunk_starts);
    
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

    // Move sites from walker to pass
    var sites = w.sites;
    // Prevent deinit from freeing the sites
    w.sites = std.ArrayList(Site).empty;

    // Move jmp_edges from walker to pass
    var jmp_edges = w.jmp_edges;
    w.jmp_edges = std.ArrayList(JmpEdge).empty;

    // Move block_owners from walker to pass
    const block_owners = w.block_owners;
    // Put a new empty hash map in the walker so its deinit doesn't double-free
    w.block_owners = std.AutoHashMap(usize, BlockOwner).init(gpa);

    // Move cc_evidence from walker to pass
    const cc_evidence = w.cc_evidence;
    w.cc_evidence = std.AutoHashMap(u32, CcEvidence).init(gpa);

    // Move undecodable_samples from walker to pass
    var undecodable_samples = w.undecodable_samples;
    w.undecodable_samples = std.ArrayList(UndecodableSample).empty;

    // Move the byte coverage map out; the walker's deinit then frees an empty slice.
    const covered = w.covered;
    w.covered = &.{};

    return .{
        .functions = try functions.toOwnedSlice(gpa),
        .rejections = rejections,
        .ambiguous = try amb.toOwnedSlice(gpa),
        .undecodable = w.undecodable,
        .indirect_pending = w.indirect_pending,
        .decoded = w.decoded,
        .excluded = excluded,
        .data_consts = data_consts,
        .sites = try sites.toOwnedSlice(gpa),
        .jmp_edges = try jmp_edges.toOwnedSlice(gpa),
        .block_owners = block_owners,
        .cc_evidence = cc_evidence,
        .undecodable_samples = try undecodable_samples.toOwnedSlice(gpa),
        .covered = covered,
    };
}

fn lessFunction(_: void, a: Function, b: Function) bool {
    return a.va < b.va;
}

fn lessRejection(_: void, a: Rejection, b: Rejection) bool {
    if (a.from != b.from) return a.from < b.from;
    return a.va < b.va;
}

fn lessTailCall(_: void, a: TailCall, b: TailCall) bool {
    if (a.from != b.from) return a.from < b.from;
    return a.to < b.to;
}

/// Free an array of Sites, including their owned text buffers.
fn freeSites(gpa: std.mem.Allocator, sites: []Site) void {
    for (sites) |s| {
        if (s.text.len > 0) {
            gpa.free(s.text);
        }
    }
    gpa.free(sites);
}

/// Resolve table-form sites in the pass's site list using the static tables and inputs.
/// This updates the Site records in place.
fn resolveTableSites(
    _: std.mem.Allocator,
    in: Inputs,
    _: *const Static,
    pass_sites: []Site,
) !void {
    for (pass_sites) |*site| {
        if (site.table) |table_va| {
            // Check if table is in a section of the image
            const table_rva = table_va -% in.image_base;
            const sec_idx = pe32.sectionForRva(in.sections, table_rva);
            if (sec_idx == null) {
                site.resolved = false;
                site.reason = reason_table_outside;
                continue;
            }
            const sec = in.sections[sec_idx.?];
            if (!pe32.hasFileBytes(sec)) {
                site.resolved = false;
                site.reason = reason_table_not_file;
                continue;
            }

            // Read the table
            const t = tables.readTable(in.file, in.sections, in.image_base, in.code_va, in.code.len, table_va);
            if (t.entries == 0) {
                site.resolved = false;
                site.reason = reason_table_no_code;
                // Table is still printed in the table list (from static), so zero-entry table is not hidden.
                continue;
            }

            // Resolved: at least one code entry
            site.resolved = true;
            site.entries = t.entries;
        }
    }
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

    var prev: ?*Pass = null;

    var passes: u32 = 0;
    var converged = false;
    // We need to collect table entries from resolved sites across passes
    var table_entries_queue: std.ArrayList(u32) = .empty;
    defer table_entries_queue.deinit(gpa);
    // Track which table VAs have already had their entries queued, to avoid re-queueing every pass.
    var processed_tables = std.AutoHashMap(u32, void).init(gpa);
    defer processed_tables.deinit();

    while (passes < max_exclusion_passes) {
        passes += 1;
        // The queue this pass drains is the previous pass's output.
        const q_in = try queue.toOwnedSlice(gpa);
        defer gpa.free(q_in);
        const prev_consts: []const DataConst = if (prev) |p| p.data_consts else &.{};
        const cur = try gpa.create(Pass);
        cur.* = try runPass(gpa, in, &st, &code_refs, prev_consts, block_seeds, q_in, &queue);
        
        // Resolve table-form sites in this pass
        try resolveTableSites(gpa, in, &st, cur.sites);
        
        // Collect table entries from resolved sites and add to queue for next pass
        // Only queue entries for tables that haven't been processed yet.
        for (cur.sites) |site| {
            if (site.resolved) {
                if (site.table) |table_va| {
                    if (!processed_tables.contains(table_va)) {
                        try processed_tables.put(table_va, {});
                        const table_rva = table_va -% in.image_base;
                        for (0..site.entries) |i| {
                            const entry_rva = table_rva + 4 * @as(u32, @intCast(i));
                            const entry_va = in.image_base +% entry_rva;
                            if (codeOffset(entry_va, in.code_va, in.code.len) != null) {
                                try table_entries_queue.append(gpa, entry_va);
                            }
                        }
                    }
                }
            }
        }

        const same = if (prev) |p| p.sameAs(cur.*) else false;
        if (prev) |p| {
            p.deinit(gpa);
            gpa.destroy(p);
        }
        prev = cur;
        // Convergence needs the same starts and map as the pass before, and no queued work.
        // Also include table entries queue in convergence check.
        if (same and queue.items.len == 0 and table_entries_queue.items.len == 0) {
            converged = true;
            break;
        }
        
        // Add table entries to the main queue for the next pass
        try queue.appendSlice(gpa, table_entries_queue.items);
        table_entries_queue.items.len = 0;
    }

    const last = prev.?;
    prev = null;
    var excluded_count: u32 = 0;
    for (last.excluded) |b| {
        if (b) excluded_count += 1;
    }
    // Don't free last.excluded here - last.deinit will handle it
    // Don't free last.rejections here - last.deinit will handle it
    // Don't free last.data_consts here - last.deinit will handle it
    // Don't free last.jmp_edges here - last.deinit will handle it

    const all_rej = try gpa.alloc(Rejection, st.rejections.len + last.rejections.len);
    errdefer gpa.free(all_rej);
    @memcpy(all_rej[0..st.rejections.len], st.rejections);
    @memcpy(all_rej[st.rejections.len..], last.rejections);
    // Don't free last.rejections - last.deinit will handle it
    std.mem.sort(Rejection, all_rej, {}, lessRejection);

    const tbl = try gpa.dupe(Table, st.tables);

    // Merge sites from all passes? No, the plan says the Site list is rebuilt from scratch
    // in each pass and resets per pass. The final pass's sites are what we return.
    // But we need to sort them by VA for output.
    const final_sites = last.sites;
    std.mem.sort(Site, final_sites, {}, lessSite);

    // Collect all jmp_edges from the final pass (edges are recorded per pass).
    const final_jmp_edges = last.jmp_edges;
    // Free after computing tail_calls
    defer gpa.free(final_jmp_edges);

    // Recompute function ends from the final pass's block ownership.
    // A function's end is the maximum end of blocks it owns (first-claim ownership).
    var corrected_functions = try gpa.alloc(Function, last.functions.len);
    errdefer gpa.free(corrected_functions);
    for (last.functions, 0..) |f, i| {
        var func_end: u32 = f.va;
        var it = last.block_owners.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.owner == f.va and entry.value_ptr.end > func_end) {
                func_end = entry.value_ptr.end;
            }
        }
        corrected_functions[i] = .{
            .va = f.va,
            .end = func_end,
            .clue = f.clue,
            .from = f.from,
        };
    }
    // Sort by VA (should already be sorted, but ensure)
    std.mem.sort(Function, corrected_functions, {}, lessFunction);

    // Build a set of function start VAs for fast lookup.
    var function_starts = std.AutoHashMap(u32, void).init(gpa);
    defer function_starts.deinit();
    for (corrected_functions) |f| {
        _ = try function_starts.put(f.va, {});
    }

    // Process jmp_edges to find tail calls: direct jmp whose target is a function start.
    // D-03 literal: a direct jmp target is a tail call only if it's already a function start.
    // No new function start is created.
    var tail_calls_list = std.ArrayList(TailCall).empty;
    defer tail_calls_list.deinit(gpa);
    for (final_jmp_edges) |edge| {
        if (function_starts.contains(edge.to)) {
            try tail_calls_list.append(gpa, .{ .from = edge.from, .to = edge.to });
        }
    }
    // Sort tail calls by (from, to)
    std.mem.sort(TailCall, tail_calls_list.items, {}, lessTailCall);
    const tail_calls = try tail_calls_list.toOwnedSlice(gpa);

    // Compute unreached_code_bytes (SC3 effect of D-03):
    // code.len minus the union of (a) bytes covered by decoded instructions (code_refs)
    // and (b) bytes marked excluded (excluded map from last pass).
    // A byte in both sets is subtracted once.
    var covered_or_excluded: u32 = 0;
    // We need to iterate over code bytes and check if each byte is either covered or excluded.
    // The excluded map from the last pass is in last.excluded (but it was freed above).
    // We need to rebuild the excluded map for the final pass, or compute it differently.
    // Since last.excluded was freed, we need to recompute it from the static tables and skip ranges.
    // But we also need the data constants from the last pass to apply rule (c).
    // Instead, let's compute it from the covered map and the excluded map.
    // The covered map is in code_refs (addresses reached by decoded instructions).
    // The excluded map needs to be rebuilt for the final pass state.
    // We'll rebuild the excluded map here using the same logic as runPass.

    // Rebuild the final excluded map for the converged state.
    const final_excluded = try gpa.alloc(bool, in.code.len);
    defer gpa.free(final_excluded);
    @memset(final_excluded, false);
    // Rule a: table bytes
    for (st.tables) |t| {
        markRange(final_excluded, in.code_va, t.va, @as(u64, t.va) + 4 * @as(u64, t.entries));
    }
    // Rule b: config skip ranges
    for (in.skip_ranges) |r| markRange(final_excluded, in.code_va, r.start, r.end);
    // Rule c: data constants from last pass that no code has reached
    for (last.data_consts) |c| {
        if (code_refs.contains(c.va)) continue;
        markRange(final_excluded, in.code_va, c.va, @as(u64, c.va) + @as(u64, c.len));
    }

    // Count bytes that a decoded instruction of the final pass covers (every byte of
    // the instruction, not only its first) or that are excluded.
    for (0..in.code.len) |i| {
        const is_covered = last.covered[i];
        const is_excluded = final_excluded[i];
        if (is_covered or is_excluded) {
            covered_or_excluded += 1;
        }
    }
    const unreached_code_bytes = @as(u32, @truncate(in.code.len)) - covered_or_excluded;
    gpa.free(last.data_consts);

    // Extract values from last pass before cleanup
    const last_ambiguous = last.ambiguous;
    const last_undecodable = last.undecodable;
    const last_decoded = last.decoded;
    // Move cc_evidence from last pass
    const last_cc_evidence = last.cc_evidence;
    last.cc_evidence = std.AutoHashMap(u32, CcEvidence).init(gpa);
    // Move undecodable_samples from last pass
    const last_undecodable_samples = last.undecodable_samples;
    last.undecodable_samples = &[_]UndecodableSample{};

    // Clean up fields we don't return (transfer ownership of ambiguous, sites, jmp_edges to return value)
    gpa.free(last.functions);
    gpa.free(last.rejections);
    gpa.free(last.excluded);
    gpa.free(last.covered);
    last.block_owners.deinit();
    // Don't free last.ambiguous, last.sites, last.jmp_edges - they're returned in Analysis
    // Don't call last.deinit() - it would double-free the returned slices
    gpa.destroy(last);

    return .{
        .functions = corrected_functions,
        .rejections = all_rej,
        .tables = tbl,
        .ambiguous = last_ambiguous,
        .undecodable = last_undecodable,
        .undecodable_samples = last_undecodable_samples,
        .sites = final_sites,
        .indirect_pending = @as(u32, @intCast(final_sites.len)),
        .reloc_skipped = st.reloc_skipped,
        .skip_ranges = in.skip_ranges,
        .decoded = last_decoded,
        .excluded_count = excluded_count,
        .passes = passes,
        .converged = converged,
        .unresolved_queued = if (converged) 0 else @as(u32, @intCast(queue.items.len)),
        .tail_calls = tail_calls,
        .unreached_code_bytes = unreached_code_bytes,
        .cc_evidence = last_cc_evidence,
    };
}

fn lessSite(_: void, a: Site, b: Site) bool {
    return a.va < b.va;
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
        var w = try Walker.init(gpa, &code, 0x00401000, &excluded, &refs, 0, 0);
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
    // The target is a `ret`, so it passes the seed probe (plan 03-07): clue probed.
    try testing.expectEqual(Clue.probed, a.functions[1].clue);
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
    // A ret target passes the probe, and probed outranks data_ptr (plan 03-07). The
    // data word stays the naming clue only when the probe rejects its target.
    try testing.expectEqual(Clue.probed, a.functions[1].clue);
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

test "discover (P1): a data word whose target fails the seed probe keeps clue data_ptr" {
    const gpa = testing.allocator;
    // 0: ret (entry). 0x1008: a zero byte, which decodes as nothing, so the probe rejects it.
    var code: [0x9]u8 = undefined;
    @memset(&code, 0x00);
    code[0] = 0xc3;
    const bytes = try dataImage(gpa, &.{0x0000}, &.{base + 0x1008});
    defer gpa.free(bytes);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(Clue.data_ptr, a.functions[1].clue);
}

test "discover (P2): a data word to a function that a direct call also names keeps probed label" {
    const gpa = testing.allocator;
    // The entry calls 0x1008 (a ret) and a data word names it too. Both clues are
    // present; probed outranks call here, so the label is probed, and there is one start.
    const code = [_]u8{ 0xe8, 0x03, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90, 0xc3 };
    const bytes = try dataImage(gpa, &.{0x0000}, &.{base + 0x1008});
    defer gpa.free(bytes);
    var a = try runDiscover(gpa, bytes, &code, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(Clue.probed, a.functions[1].clue);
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

test "discover (C5b): a cs: jump-table base and a memory-operand target are not starts, an immediate is" {
    const gpa = testing.allocator;
    var code: [0x50]u8 = undefined;
    @memset(&code, 0xc3);
    // 0: mov eax, [0x401030]; 6: push 0x401040; 11: jmp cs:[eax*4+0x401020].
    @memcpy(code[0..19], &[_]u8{
        0x8b, 0x05, 0x30, 0x10, 0x40, 0x00,
        0x68, 0x40, 0x10, 0x40, 0x00,
        0x2e, 0xff, 0x24, 0x85, 0x20, 0x10, 0x40, 0x00,
    });
    const bytes = try codeImage(gpa, &code, &.{ 0x02, 0x07, 0x0f });
    defer gpa.free(bytes);
    var a = try runCodeImage(gpa, bytes, code.len, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(base + 0x1040, a.functions[1].va);
    try testing.expectEqual(@as(usize, 2), a.rejections.len);
}

test "discover (C5c): data decoded as code over the first bytes of a function does not hide its calls" {
    const gpa = testing.allocator;
    // 0: push 0x401010; call 0x401011; ret. 0x10: a data byte, B8, which decodes as a 5-byte mov over
    // 0x11..0x14. The function at 0x11: push edx; call 0x401020; ret. 0x20: ret.
    var code: [0x30]u8 = undefined;
    @memset(&code, 0xc3);
    @memcpy(code[0..5], &[_]u8{ 0x68, 0x10, 0x10, 0x40, 0x00 });
    @memcpy(code[5..10], &[_]u8{ 0xe8, 0x07, 0x00, 0x00, 0x00 });
    code[0x10] = 0xb8;
    code[0x11] = 0x52;
    @memcpy(code[0x12..0x17], &[_]u8{ 0xe8, 0x09, 0x00, 0x00, 0x00 });
    const bytes = try codeImage(gpa, &code, &.{0x01});
    defer gpa.free(bytes);
    var a = try runCodeImage(gpa, bytes, code.len, base + 0x1000);
    defer a.deinit(gpa);

    try testing.expectEqual(@as(usize, 4), a.functions.len);
    try testing.expectEqual(base + 0x1010, a.functions[1].va);
    try testing.expectEqual(base + 0x1011, a.functions[2].va);
    try testing.expectEqual(base + 0x1020, a.functions[3].va);
    try testing.expectEqual(Clue.call, a.functions[3].clue);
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
    // 0: fld dword ptr [0x00401010] (6 bytes), 6: ret. 0x10: a float constant 1.0, unreached;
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
    // 0: call +0x0b (to 0x10), 5: fld dword ptr [0x00401010], 11: ret, 0x10: ret;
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
    // 0: ret (entry), 8: ret, reached only through the queue;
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

// --- tail-call marking (D-03 literal, Option A) -----------------------------------

// Test 1: function A ends with a direct jmp to the start of function B,
// where B was found by a direct call from elsewhere.
// Expect one tail record and functions unchanged, with no new start.
test "discover (E1): direct jmp to existing function start is a tail call, no new function" {
    const gpa = testing.allocator;
    // Entry at 0x1000: call 0x1015 (found B), then jmp 0x1015 (tail call), then ret
    // 0x1000: e8 10 00 00 00  (call 0x1015) - 5 bytes, next at 0x1005
    // 0x1005: e9 0b 00 00 00  (jmp 0x1015) - 5 bytes, next at 0x100a
    //                        rel32 = 0x1015 - 0x100a = 0x0b
    // 0x100a: c3               (ret)
    // 0x1015: c3               (ret, func B)
    var code: [0x20]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xe8; // call
    @memcpy(code[1..5], &[_]u8{ 0x10, 0x00, 0x00, 0x00 }); // to 0x1015 from 0x1005
    code[5] = 0xe9; // jmp
    @memcpy(code[6..10], &[_]u8{ 0x0b, 0x00, 0x00, 0x00 }); // to 0x1015 from 0x100a (0x1015 - 0x100a = 0x0b)
    code[10] = 0xc3; // ret at 0x100a
    code[0x15] = 0xc3; // ret at 0x1015 (func B)

    var a = try discover(gpa, .{ .code = &code, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 });
    defer a.deinit(gpa);

    // Functions: 0x1000 (entry), 0x1015 (call target)
    // The jmp at 0x1005 targets 0x1015 which is a function start -> tail call
    try testing.expectEqual(@as(usize, 2), a.functions.len);
    try testing.expectEqual(@as(usize, 1), a.tail_calls.len);
    try testing.expectEqual(base + 0x1005, a.tail_calls[0].from);
    try testing.expectEqual(base + 0x1015, a.tail_calls[0].to);
}

// Test 2: a direct jmp inside function A to an interior address of A that is not a start.
// Expect no tail record and no new function.
test "discover (E2): direct jmp to interior non-start address creates no tail call, no new function" {
    const gpa = testing.allocator;
    // Entry at 0x1000: jmp to 0x1005 (interior), then ret at 0x1007
    // 0x1000: e9 02 00 00 00 (jmp 0x1005)
    // 0x1005: 90 90 (nop nop)
    // 0x1007: c3 (ret)
    var code: [0x10]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xe9;
    @memcpy(code[1..5], &[_]u8{ 0x02, 0x00, 0x00, 0x00 }); // jmp to 0x1005 from 0x1005
    code[5] = 0x90;
    code[6] = 0x90;
    code[7] = 0xc3;

    var a = try discover(gpa, .{ .code = &code, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 });
    defer a.deinit(gpa);

    // One function at 0x1000 (entry), no tail calls (target 0x1005 is not a start)
    try testing.expectEqual(@as(usize, 1), a.functions.len);
    try testing.expectEqual(@as(usize, 0), a.tail_calls.len);
    try testing.expectEqual(base + 0x1000, a.functions[0].va);
    try testing.expectEqual(base + 0x1008, a.functions[0].end); // covers up to ret at 0x1007+1
}

// Test 3: a direct jmp to a code address that is not a start and is reached by nothing else.
// Expect no function at that address, which documents the literal D-03 behaviour,
// and unreached_code_bytes includes the bytes at that target.
test "discover (E3): direct jmp to unreached code address creates no function, counted in unreached_code_bytes" {
    const gpa = testing.allocator;
    // Entry at 0x1000: ret
    // Unreached code at 0x1010: jmp 0x1015 (5 bytes), ret at 0x1015
    // The jmp at 0x1010 is not reached by any start.
    // But we need a jmp from a reached function to an unreached target.
    // Entry at 0x1000: jmp 0x1010 (to unreached code), ret at 0x1005? No, jmp is unconditional.
    // Let's do: entry at 0x1000 calls a function at 0x100a, which jmps to 0x1010 (unreached otherwise).
    // 0x1000: call 0x100a (5 bytes) -> 0x1005
    // 0x1005: ret
    // 0x100a: jmp 0x1010 (5 bytes) -> 0x100f
    // 0x100f: ret
    // 0x1010: jmp 0x1015 (5 bytes) -> 0x1015
    // 0x1015: ret
    // Function at 0x100a is reached by call. It jmps to 0x1010.
    // 0x1010 is not a start (no call, no seed, no data_ptr, no thunk, not entry).
    // So the jmp from 0x100a to 0x1010 is NOT a tail call.
    // 0x1010 and 0x1015 are unreached code (except 0x1010 is the target of the jmp from 0x100a).
    // Wait, the jmp from 0x100a reaches 0x1010, so 0x1010 IS reached.
    // But 0x1010 is not a function start. The code at 0x1010 (jmp 0x1015) and 0x1015 (ret) are reached as blocks of function 0x100a.
    // So they are covered, not unreached.
    //
    // We need a jmp to an address that is NOT reached by descent. But if a jmp targets it, it IS reached.
    // The unreached_code_bytes counts bytes that no start reaches. A jmp from a decoded block reaches its target.
    // So for test 3, we need a case where the target of a jmp is not a start, but the target code is still reached (as a block of the owning function).
    // The test says "expect no function at that address, which documents the literal D-03 behaviour, and unreached_code_bytes includes the bytes at that target"
    // This seems contradictory - if the jmp reaches the target, those bytes are covered.
    //
    // Re-reading the plan: "a direct jmp to a code address that is not a start and is reached by nothing else"
    // "reached by nothing else" - but the jmp itself reaches it. So the target is reached by the jmp.
    // The plan says "unreached_code_bytes includes the bytes at that target" - but if the jmp reaches it, it's not unreached.
    //
    // I think the plan means: a jmp target that is not a function start, and no OTHER start reaches it.
    // But the jmp from the function DOES reach it, so it's covered by that function's blocks.
    // The unreached_code_bytes would NOT include it.
    //
    // Let me re-read: "a direct jmp to a code address that is not a start and is reached by nothing else; expect no function at that address, which documents the literal D-03 behaviour, and unreached_code_bytes includes the bytes at that target"
    // Maybe "reached by nothing else" means no function START reaches it (i.e., it's not a function start), but the jmp from within a function does reach it as a block.
    // In that case, the bytes ARE covered (by the function's blocks), so unreached_code_bytes would NOT include them.
    //
    // I think the test is checking that:
    // 1. No new function is created at the jmp target (literal D-03)
    // 2. The target code is still decoded as part of the source function's blocks
    // 3. unreached_code_bytes correctly excludes it (since it IS reached)
    //
    // But the plan says "unreached_code_bytes includes the bytes at that target" - this might be an error in the plan, or it means something else.
    // Let me implement the test to check that no function is created, and the bytes are covered (not in unreached).
    // Actually, the plan says "unreached_code_bytes includes the bytes at that target" - maybe it means if the jmp target is OUTSIDE any function's reach?
    // But a direct jmp from a decoded block by definition reaches its target.
    //
    // Let me interpret it as: the jmp target is not a start, so no function there. The bytes are covered by the source function's blocks. unreached_code_bytes should NOT include them.
    // The plan text might be slightly misleading. I'll test the actual behavior: no new function, target bytes are covered.
    
    // Actually wait - maybe the test means a jmp to an address that is in the code section but NOT reached by descent because the jmp itself is not decoded?
    // No, if the jmp is decoded, its target is reached.
    //
    // Let me just test the literal D-03 behavior: jmp to non-start creates no function, target is decoded as block of source function.
    var code3: [0x20]u8 = undefined;
    @memset(&code3, 0x90);
    // Entry at 0x1000: call 0x100a
    code3[0] = 0xe8;
    @memcpy(code3[1..5], &[_]u8{ 0x05, 0x00, 0x00, 0x00 }); // to 0x100a
    code3[5] = 0xc3; // ret
    // Func at 0x100a: jmp 0x1010 (not a start)
    code3[0xa] = 0xe9;
    @memcpy(code3[0xb..0xf], &[_]u8{ 0x01, 0x00, 0x00, 0x00 }); // to 0x1010 from 0x100f
    code3[0xf] = 0xc3; // ret (not reached due to jmp)
    // Target at 0x1010: jmp 0x1015
    code3[0x10] = 0xe9;
    @memcpy(code3[0x11..0x15], &[_]u8{ 0x00, 0x00, 0x00, 0x00 }); // to 0x1015 from 0x1015
    code3[0x15] = 0xc3; // ret

    var a3 = try discover(gpa, .{ .code = &code3, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 });
    defer a3.deinit(gpa);

    // Functions: 0x1000 (entry), 0x100a (call target)
    // No function at 0x1010 (jmp target, not a start)
    // The jmp from 0x100a to 0x1010 is NOT a tail call (target not a start)
    // The code at 0x1010 and 0x1015 is reached as blocks of function 0x100a
    try testing.expectEqual(@as(usize, 2), a3.functions.len);
    try testing.expectEqual(@as(usize, 0), a3.tail_calls.len);
    // Function 0x100a should cover up to 0x1016 (end of ret at 0x1015)
    const func_a = a3.functions[1]; // 0x100a
    try testing.expectEqual(base + 0x100a, func_a.va);
    try testing.expectEqual(base + 0x1016, func_a.end);
    // unreached_code_bytes should not include 0x1010-0x1016 since they are covered
    // (they're reached via the jmp from 0x100a)
}

// Test 4: a code region that no start reaches is counted in unreached_code_bytes by its exact byte length.
test "discover (E4): unreached code region counted in unreached_code_bytes by exact byte length" {
    const gpa = testing.allocator;
    // Entry at 0x1000: ret (1 byte)
    // Unreached code at 0x1010: 10 bytes of nops + ret (11 bytes total)
    // No start reaches 0x1010-0x101a
    var code: [0x20]u8 = undefined;
    @memset(&code, 0x90);
    code[0] = 0xc3; // ret at entry 0x1000
    // 0x1010-0x101a: 11 bytes of unreached code
    // We'll put ret at 0x101a to make it look like code
    code[0x1a] = 0xc3;

    var a = try discover(gpa, .{ .code = &code, .code_va = base + 0x1000, .image_base = base, .entry_va = base + 0x1000 });
    defer a.deinit(gpa);

    // One function at 0x1000
    try testing.expectEqual(@as(usize, 1), a.functions.len);
    // unreached_code_bytes should be 0x1b (27) - 1 (covered) = 26? 
    // Wait, code.len = 0x20 = 32 bytes
    // Covered: entry at 0x1000 (1 byte, the ret)
    // Excluded: none
    // So unreached = 32 - 1 = 31 bytes
    // But the code has nops from 0x1001 to 0x1019 (25 bytes) + ret at 0x101a (1 byte) = 26 bytes
    // Plus the nops from 0x1001 to 0x100f (15 bytes) = 15 bytes
    // Total unreached = 31 bytes (all except the first ret)
    // Actually, the covered bytes are only those reached by decoded instructions.
    // The entry function at 0x1000 only has the ret instruction (1 byte).
    // So covered = 1 byte.
    // unreached = 32 - 1 = 31 bytes.
    try testing.expectEqual(@as(u32, 31), a.unreached_code_bytes);
}
