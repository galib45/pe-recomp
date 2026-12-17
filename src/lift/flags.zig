const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const Val = ir.Val;

/// The six status flags of the x86 model (LIFT-01, plan 04-03). Each is one `alloca i1` in the
/// entry block. Eager i1 values are the decision recorded in research Pattern 3: LLVM promotes
/// them to SSA and deletes the ones nothing reads, so the cost falls only at exits, calls and
/// tail calls, where `emitPublish` packs them into the recomp32 EFLAGS words.
pub const Flag = enum { cf, pf, af, zf, sf, of };

/// Every status flag, in the order `emitEntryUnpack` and `emitPublish` walk them.
pub const all_flags = [_]Flag{ .cf, .pf, .af, .zf, .sf, .of };

/// Name of a flag's alloca (`%cf`) and of its `i1` value.
pub fn name(f: Flag) []const u8 {
    return @tagName(f);
}

/// EFLAGS bit position of each status flag, as recomp_types.h reads them in FK_EFLAGS form:
/// CF 0, PF 2, AF 4, ZF 6, SF 7, OF 11.
pub fn bitOf(f: Flag) u5 {
    return switch (f) {
        .cf => 0,
        .pf => 2,
        .af => 4,
        .zf => 6,
        .sf => 7,
        .of => 11,
    };
}

/// Bits every published word carries: bit 1 reads as one, and IF (0x200) is set in any
/// process the runtime hosts (recomp_types.h RECOMP_EFLAGS_FIXED). Printed as 514 in the IR.
pub const fixed_bits: i64 = 0x202;

/// The FK_EFLAGS kind word (recomp_types.h).
pub const kind_eflags: i64 = 8;

/// The entry kinds the guard accepts: 1 (FK_CMP) to 8 (FK_EFLAGS), after the low byte is masked (plan 06-08b,
/// D-20). Kind 0 (FK_NONE) and kinds above 8 trap, as before.
pub const entry_kind_count: i64 = 8;

/// The six status allocas and DF, all in the entry block so mem2reg can promote them. DF is not
/// part of FK_EFLAGS (recomp32 keeps it out of the packed word), so it is not unpacked on entry
/// and not published at exits. It starts clear on every function entry, and a function that sets
/// it (std) does not hand it back: DF is assumed clear across guest calls (plan 04-06 assumption).
pub fn emitAllocas(w: *ir.Writer) !void {
    try w.line("  %cf = alloca i1, align 1", .{});
    try w.line("  %pf = alloca i1, align 1", .{});
    try w.line("  %af = alloca i1, align 1", .{});
    try w.line("  %zf = alloca i1, align 1", .{});
    try w.line("  %sf = alloca i1, align 1", .{});
    try w.line("  %of = alloca i1, align 1", .{});
    try w.line("  %df = alloca i1, align 1", .{});
    try w.line("  store i1 false, ptr %df, align 1", .{});
}

/// DF's bit in the EFLAGS word (EFLAGS bit 10).
pub const df_bit: u5 = 10;

/// Load DF's current `i1` value.
pub fn loadDf(w: *ir.Writer) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = load i1, ptr %df, align 1", .{t});
    return .{ .tmp = t };
}

/// Store an `i1` value into DF.
pub fn storeDf(w: *ir.Writer, v: Val) !void {
    try w.line("  store i1 {f}, ptr %df, align 1", .{v});
}

/// The packed EFLAGS word of the six status flags over the fixed bits (`emitPublish` packs the same
/// word for an exit). Returns a temporary.
pub fn packWord(w: *ir.Writer) !Val {
    var acc: Val = .{ .konst = fixed_bits };
    for (all_flags) |f| {
        const bit = try load(w, f);
        const z = w.tmp();
        try w.line("  %t{d} = zext i1 {f} to i32", .{ z, bit });
        var term: Val = .{ .tmp = z };
        if (bitOf(f) != 0) {
            const shifted = w.tmp();
            try w.line("  %t{d} = shl i32 {f}, {d}", .{ shifted, term, bitOf(f) });
            term = .{ .tmp = shifted };
        }
        const merged = w.tmp();
        try w.line("  %t{d} = or i32 {f}, {f}", .{ merged, acc, term });
        acc = .{ .tmp = merged };
    }
    return acc;
}

/// The packed word with DF at bit 10: what pushfd pushes.
pub fn packWordDf(w: *ir.Writer) !Val {
    const word = try packWord(w);
    const z = w.tmp();
    try w.line("  %t{d} = zext i1 {f} to i32", .{ z, try loadDf(w) });
    const shifted = w.tmp();
    try w.line("  %t{d} = shl i32 %t{d}, {d}", .{ shifted, z, df_bit });
    const merged = w.tmp();
    try w.line("  %t{d} = or i32 {f}, %t{d}", .{ merged, word, shifted });
    return .{ .tmp = merged };
}

/// Set the six status flags and DF from an EFLAGS word (popfd). Bits the lifter does not model
/// (the fixed bits, IF and the rest) are ignored.
pub fn unpackWord(w: *ir.Writer, word: Val) !void {
    for (all_flags) |f| {
        const masked = w.tmp();
        try w.line("  %t{d} = and i32 {f}, {d}", .{ masked, word, @as(u32, 1) << bitOf(f) });
        const bit = w.tmp();
        try w.line("  %t{d} = icmp ne i32 %t{d}, 0", .{ bit, masked });
        try store(w, f, .{ .tmp = bit });
    }
    const masked = w.tmp();
    try w.line("  %t{d} = and i32 {f}, {d}", .{ masked, word, @as(u32, 1) << df_bit });
    const bit = w.tmp();
    try w.line("  %t{d} = icmp ne i32 %t{d}, 0", .{ bit, masked });
    try storeDf(w, .{ .tmp = bit });
}

/// The reason of the entry kind trap. In whole mode the emitter writes it as the constant
/// `@.trap.<VA8>.kind` (emit.zig) and the call logs the kind value with it.
pub const entry_kind_reason = "entry flag kind";

/// Entry block tail. The lazy tuple (`@g_flag_k`, `@g_flag_a`, `@g_flag_b`, `@g_flag_cf`) becomes one EFLAGS
/// word through `pe_recomp_entry_word` (plan 06-08b, D-20), a port of recomp_eflags, and the word is unpacked
/// into the six allocas. The kind's low byte 1 to 8 branches to the start block (kind 8 is the word itself).
/// Kind 0 and kinds above 8 branch to a trap block: they are not entry kinds, and must not be read as flags
/// silently. The trap block follows the entry block and ends the function's entry phase.
/// Function mode calls `llvm.trap` (Phase 4 harness sees SIGILL). Whole mode calls
/// `pe_recomp_trap(kind, reason)` (plan 06-03), which logs the kind and exits.
/// `trace` (plan 06-06, `lift --all --trace-enter`) adds a block between the kind check and the start
/// block: `call void @recomp_trace_enter(i32 <va>)`, then the branch on to `b_<VA8>`. It sits there so it runs
/// once per entry and not on a back edge to the start block. RECOMP_ENTER (recomp_types.h:1551) orders
/// `g_cur_func = va; RECOMP_FLAGS_IN(); recomp_trace_enter(va);`, and this block follows the same order.
pub fn emitEntryUnpack(w: *ir.Writer, start_va: u32, whole: bool, trace: bool) !void {
    var buf: [8]u8 = undefined;
    const va = ir.va8(&buf, start_va);

    const kind = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_flag_k, align 4", .{kind});
    const a = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_flag_a, align 4", .{a});
    const b = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_flag_b, align 4", .{b});
    const cf = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_flag_cf, align 4", .{cf});
    // The status word of the lazy tuple (recomp_eflags; kind 8 is the word itself). The helper is called for
    // every kind: it returns the carry for a kind it does not know, and the kind check below decides.
    const word = w.tmp();
    try w.line("  %t{d} = call i32 @pe_recomp_entry_word(i32 %t{d}, i32 %t{d}, i32 %t{d}, i32 %t{d})", .{ word, kind, a, b, cf });
    for (all_flags) |f| {
        const masked = w.tmp();
        try w.line("  %t{d} = and i32 %t{d}, {d}", .{ masked, word, @as(u32, 1) << bitOf(f) });
        const bit = w.tmp();
        try w.line("  %t{d} = icmp ne i32 %t{d}, 0", .{ bit, masked });
        try w.line("  store i1 %t{d}, ptr %{s}, align 1", .{ bit, name(f) });
    }

    // Accept kinds 1 to 8 (after masking the low byte): (low - 1) unsigned below 8. Kind 0 and above 8 trap.
    const low = w.tmp();
    try w.line("  %t{d} = and i32 %t{d}, 255", .{ low, kind });
    const km1 = w.tmp();
    try w.line("  %t{d} = sub i32 %t{d}, 1", .{ km1, low });
    const bad = w.tmp();
    try w.line("  %t{d} = icmp uge i32 %t{d}, {d}", .{ bad, km1, entry_kind_count });
    const next: []const u8 = if (trace) "trace" else "b";
    try w.line("  br i1 %t{d}, label %badkind_{s}, label %{s}_{s}", .{ bad, va, next, va });
    try w.line("badkind_{s}:", .{va});
    if (whole) {
        // The constant @.trap.<VA8>.kind is module-level, written before the define (emit.zig).
        try w.line("  call void @pe_recomp_trap(i32 %t{d}, ptr @.trap.{s}.kind)", .{ kind, va });
    } else {
        try w.line("  call void @llvm.trap()", .{});
    }
    try w.line("  unreachable", .{});
    if (trace) {
        try w.line("trace_{s}:", .{va});
        try w.line("  call void @recomp_trace_enter(i32 {d})", .{@as(i32, @bitCast(start_va))});
        try w.line("  br label %b_{s}", .{va});
    }
}

/// Load a flag's current `i1` value from its alloca.
pub fn load(w: *ir.Writer, f: Flag) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = load i1, ptr %{s}, align 1", .{ t, name(f) });
    return .{ .tmp = t };
}

/// Store an `i1` value (a temporary or the constant 0 or 1) into a flag's alloca.
pub fn store(w: *ir.Writer, f: Flag, v: Val) !void {
    try w.line("  store i1 {f}, ptr %{s}, align 1", .{ v, name(f) });
}

/// Publish the flags at an exit: kind 8 in `@g_flag_k`, the packed word in `@g_flag_a`
/// (each flag's bit OR-ed in, plus the fixed 514), 0 in `@g_flag_b`, and CF as a 32-bit value
/// in `@g_flag_cf`. Every `ret` and, later, every call and tail call calls this once.
pub fn emitPublish(w: *ir.Writer) !void {
    var acc: Val = .{ .konst = fixed_bits };
    var cf32: Val = .{ .konst = 0 };
    for (all_flags) |f| {
        const bit = try load(w, f);
        const z = w.tmp();
        try w.line("  %t{d} = zext i1 {f} to i32", .{ z, bit });
        var term: Val = .{ .tmp = z };
        if (bitOf(f) != 0) {
            const shifted = w.tmp();
            try w.line("  %t{d} = shl i32 {f}, {d}", .{ shifted, term, bitOf(f) });
            term = .{ .tmp = shifted };
        }
        if (f == .cf) cf32 = .{ .tmp = z };
        const merged = w.tmp();
        try w.line("  %t{d} = or i32 {f}, {f}", .{ merged, acc, term });
        acc = .{ .tmp = merged };
    }
    try w.line("  store i32 {d}, ptr @g_flag_k, align 4", .{kind_eflags});
    try w.line("  store i32 {f}, ptr @g_flag_a, align 4", .{acc});
    try w.line("  store i32 0, ptr @g_flag_b, align 4", .{});
    try w.line("  store i32 {f}, ptr @g_flag_cf, align 4", .{cf32});
}

fn not1(w: *ir.Writer, v: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = xor i1 {f}, true", .{ t, v });
    return .{ .tmp = t };
}

fn binI1(w: *ir.Writer, comptime op: []const u8, a: Val, b: Val) !Val {
    const t = w.tmp();
    try w.line("  %t{d} = " ++ op ++ " i1 {f}, {f}", .{ t, a, b });
    return .{ .tmp = t };
}

/// SF xor OF: the "less" relation (signed <).
fn lessThan(w: *ir.Writer) !Val {
    return binI1(w, "xor", try load(w, .sf), try load(w, .of));
}

/// SF equals OF: the signed ">=" relation.
fn sfEqOf(w: *ir.Writer) !Val {
    return binI1(w, "icmp eq", try load(w, .sf), try load(w, .of));
}

/// The i1 value of x86 condition code `cc` (0..15 in the order O NO B AE E NE BE A S NS P NP
/// L GE LE G, the low nibble of Jcc and SETcc). Returns the temporary that holds it.
pub fn cond(w: *ir.Writer, cc: u4) !Val {
    return switch (cc) {
        0 => try load(w, .of),
        1 => try not1(w, try load(w, .of)),
        2 => try load(w, .cf),
        3 => try not1(w, try load(w, .cf)),
        4 => try load(w, .zf),
        5 => try not1(w, try load(w, .zf)),
        6 => try binI1(w, "or", try load(w, .cf), try load(w, .zf)),
        7 => try binI1(w, "and", try not1(w, try load(w, .cf)), try not1(w, try load(w, .zf))),
        8 => try load(w, .sf),
        9 => try not1(w, try load(w, .sf)),
        10 => try load(w, .pf),
        11 => try not1(w, try load(w, .pf)),
        12 => try lessThan(w),
        13 => try sfEqOf(w),
        14 => try binI1(w, "or", try load(w, .zf), try lessThan(w)),
        15 => try binI1(w, "and", try not1(w, try load(w, .zf)), try sfEqOf(w)),
    };
}

/// The number of the temporary the last line of `text` defines (`%tN = ...`), or null.
fn lastTmp(text: []const u8) ?u32 {
    const body = std.mem.trimEnd(u8, text, "\n");
    const start = if (std.mem.lastIndexOfScalar(u8, body, '\n')) |i| i + 1 else 0;
    const last = body[start..];
    const pct = std.mem.indexOf(u8, last, "%t") orelse return null;
    var end = pct + 2;
    while (end < last.len and std.ascii.isDigit(last[end])) : (end += 1) {}
    return std.fmt.parseInt(u32, last[pct + 2 .. end], 10) catch null;
}

test "flags emitAllocas declares six status allocas and DF, all in the entry block" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitAllocas(&w);
    const t = w.text();
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, t, '\n');
    while (it.next()) |l| {
        if (std.mem.indexOf(u8, l, "alloca i1") != null) count += 1;
    }
    try testing.expectEqual(@as(usize, 7), count);
    for (all_flags) |f| {
        var buf: [16]u8 = undefined;
        const want = try std.fmt.bufPrint(&buf, "%{s} = alloca i1", .{name(f)});
        try testing.expect(std.mem.indexOf(u8, t, want) != null);
    }
    // DF starts clear and is not one of the six packed flags.
    try testing.expect(std.mem.indexOf(u8, t, "%df = alloca i1") != null);
    try testing.expect(std.mem.indexOf(u8, t, "store i1 false, ptr %df") != null);
}

test "flags packWordDf packs DF at bit 10 over the fixed 514, and unpackWord reads it back" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try packWordDf(&w);
    const p = w.text();
    try testing.expect(std.mem.indexOf(u8, p, "load i1, ptr %df") != null);
    try testing.expect(std.mem.indexOf(u8, p, "or i32 514, ") != null);
    try testing.expect(std.mem.indexOf(u8, p, "shl i32 %t") != null);
    try testing.expect(std.mem.indexOf(u8, p, ", 10\n") != null);

    var u = ir.Writer.init(testing.allocator);
    defer u.deinit();
    try unpackWord(&u, .{ .tmp = 99 });
    const t = u.text();
    try testing.expect(std.mem.indexOf(u8, t, "and i32 %t99, 1024\n") != null); // DF is bit 10
    try testing.expect(std.mem.indexOf(u8, t, "store i1 %t") != null);
    try testing.expect(std.mem.indexOf(u8, t, "ptr %df") != null);
}

test "flags entry unpack: the lazy tuple goes through pe_recomp_entry_word, and kinds 1 to 8 pass (plan 06-08b)" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitEntryUnpack(&w, 0x00401000, false, false);
    const t = w.text();
    // Four loads (kind %t0, a %t1, b %t2, cf %t3), then the word (%t4); the six flags are bits of %t4.
    try testing.expect(std.mem.indexOf(u8, t, "load i32, ptr @g_flag_a") != null);
    try testing.expect(std.mem.indexOf(u8, t, "load i32, ptr @g_flag_b") != null);
    try testing.expect(std.mem.indexOf(u8, t, "load i32, ptr @g_flag_cf") != null);
    try testing.expect(std.mem.indexOf(u8, t, "  %t4 = call i32 @pe_recomp_entry_word(i32 %t0, i32 %t1, i32 %t2, i32 %t3)\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "and i32 %t4, 1\n") != null); // CF is bit 0
    try testing.expect(std.mem.indexOf(u8, t, "and i32 %t4, 2048\n") != null); // OF is bit 11
    // The kind's low byte, then (low - 1) unsigned at least 8: kind 0 and above 8 trap, 1 to 8 pass.
    try testing.expect(std.mem.indexOf(u8, t, "and i32 %t0, 255\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "icmp uge i32 ") != null);
    try testing.expect(std.mem.indexOf(u8, t, "sub i32 ") != null);
    try testing.expect(std.mem.indexOf(u8, t, "br i1 ") != null);
    try testing.expect(std.mem.indexOf(u8, t, "label %badkind_00401000, label %b_00401000") != null);
    try testing.expect(std.mem.indexOf(u8, t, "call void @llvm.trap()") != null);
    // The old single-kind compare is gone.
    try testing.expect(std.mem.indexOf(u8, t, "icmp ne i32 %t0, 8\n") == null);
}

test "flags publish packs the six flags over the fixed 514 and stores kind 8" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitPublish(&w);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "store i32 8, ptr @g_flag_k, align 4\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "store i32 0, ptr @g_flag_b, align 4\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "or i32 514, ") != null); // the fixed bit, as a literal
    try testing.expect(std.mem.indexOf(u8, t, "zext i1 %t") != null);
    try testing.expect(std.mem.indexOf(u8, t, "shl i32 ") != null); // PF, AF, ZF, SF, OF are shifted
    try testing.expect(std.mem.indexOf(u8, t, "store i32 %t") != null); // the packed word
    try testing.expect(std.mem.indexOf(u8, t, "@g_flag_cf, align 4\n") != null);
}

test "flags condition predicates cover all 16 codes in x86 order and read the right flags" {
    // Each code reads the flags its definition names. The last defined temporary is the result.
    const Spec = struct { cc: u4, reads: []const []const u8, last_op: []const u8 };
    const specs = [_]Spec{
        .{ .cc = 0, .reads = &.{"%of"}, .last_op = "load i1" }, // O
        .{ .cc = 1, .reads = &.{"%of"}, .last_op = "xor i1" }, // NO
        .{ .cc = 2, .reads = &.{"%cf"}, .last_op = "load i1" }, // B
        .{ .cc = 3, .reads = &.{"%cf"}, .last_op = "xor i1" }, // AE
        .{ .cc = 4, .reads = &.{"%zf"}, .last_op = "load i1" }, // E
        .{ .cc = 5, .reads = &.{"%zf"}, .last_op = "xor i1" }, // NE
        .{ .cc = 6, .reads = &.{ "%cf", "%zf" }, .last_op = "or i1" }, // BE
        .{ .cc = 7, .reads = &.{ "%cf", "%zf" }, .last_op = "and i1" }, // A
        .{ .cc = 8, .reads = &.{"%sf"}, .last_op = "load i1" }, // S
        .{ .cc = 9, .reads = &.{"%sf"}, .last_op = "xor i1" }, // NS
        .{ .cc = 10, .reads = &.{"%pf"}, .last_op = "load i1" }, // P
        .{ .cc = 11, .reads = &.{"%pf"}, .last_op = "xor i1" }, // NP
        .{ .cc = 12, .reads = &.{ "%sf", "%of" }, .last_op = "xor i1" }, // L
        .{ .cc = 13, .reads = &.{ "%sf", "%of" }, .last_op = "icmp eq i1" }, // GE
        .{ .cc = 14, .reads = &.{ "%zf", "%sf", "%of" }, .last_op = "or i1" }, // LE
        .{ .cc = 15, .reads = &.{ "%zf", "%sf", "%of" }, .last_op = "and i1" }, // G
    };
    for (specs) |s| {
        var w = ir.Writer.init(testing.allocator);
        defer w.deinit();
        const v = try cond(&w, s.cc);
        const t = w.text();
        for (s.reads) |r| {
            if (std.mem.indexOf(u8, t, r) == null) {
                std.debug.print("cond {d}: text does not read {s}\n{s}", .{ s.cc, r, t });
                return error.MissingFlagRead;
            }
        }
        // The last line defines the returned temporary and uses the expected operation.
        const last = std.mem.trimEnd(u8, t, "\n");
        const line_start = std.mem.lastIndexOfScalar(u8, last, '\n') orelse 0;
        const last_line = last[line_start..];
        try testing.expect(std.mem.indexOf(u8, last_line, s.last_op) != null);
        try testing.expectEqual(@as(?u32, v.tmp), lastTmp(t));
    }
}
