const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const flags = @import("flags.zig");

/// Output ABI profile recomp32 (OD-1): the host interface of pcrecomp's recomp32
/// runtime, used at the image's own base. Names and types follow
/// `recomp_types.h` (read for names and types only, nothing copied).
///
/// Guest registers live in `i32` globals `@g_<reg>`. Lifted functions are `void()`
/// so that `musttail` can connect them later (Phase 4 plan 03+).
/// Flags enter as an FK_EFLAGS word (`@g_flag_a`) and leave the same way: see `flags.zig`.
pub const reg_names = [_][]const u8{ "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };

/// `g_mem_base` is `ptrdiff_t` on a 64-bit host: i64 in the IR. A 32-bit host
/// would change this one width.
pub const mem_base_ir_type = "i64";

/// RECOMP_RETADDR (recomp_types.h): the dummy return address a call pushes for the callee's `ret`.
pub const retaddr_ir: i32 = @bitCast(@as(u32, 0xDEAD0000));

/// RECOMP_YIELD_EVERY (recomp_types.h): back edges between two yields.
pub const yield_every: u32 = 0x10000;

/// Declarations every lifted module needs. Unused externals are harmless.
///
/// Header provenance (checked against thotd's `third_party/pcrecomp/runtime/recomp32/recomp_types.h`
/// by test/lift/interop_check.c when PE_RECOMP_RECOMP32_DIR is set, and by the extern-set test in
/// corpus.zig). A Phase 6 change to any line below must re-check the header line named here:
///   @g_eax .. @g_edi (eight registers, i32)   recomp_types.h: `extern RECOMP_HOSTDATA uint32_t g_eax, g_ecx, g_edx, g_esp;`
///                                             and `g_ebx, g_esi, g_edi, g_ebp`
///   @g_mem_base (i64)                         recomp_types.h: `extern RECOMP_HOSTDATA ptrdiff_t g_mem_base;`
///   @g_flag_k, @g_flag_a, @g_flag_b, @g_flag_cf (i32)
///                                             recomp_types.h: `RECOMP_WEAK uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf;`
///   @g_cur_func (i32)                         recomp_types.h: `extern RECOMP_HOSTDATA uint32_t g_cur_func;`
///   @g_backedges (i32)                        recomp_types.h back-edge counter (RECOMP_BACKEDGE)
///   @recomp_yield_hook (ptr)                  recomp_types.h yield hook (RECOMP_YIELD_EVERY = 0x10000)
///   declare ptr @recomp_lookup(i32)           recomp_types.h: `recomp_func_t recomp_lookup(uint32_t va);`
/// Interop additions, not in recomp_types.h (Phase 4 plan 05): `pe_recomp_unresolved` is needed
/// because the header's RECOMP_ICALL prints `ICALL: unresolved` and carries on, while recomp32
/// lowering must stop. The host defines it; Phase 6 confirms the name or picks the host's own.
/// `declare void @llvm.trap()` (flag kind guard) is an LLVM intrinsic, not a host name.
pub fn emitPrelude(w: *ir.Writer) !void {
    try w.line("; recomp32 profile: guest registers and host state are externals", .{});
    for (reg_names) |name| {
        try w.line("@g_{s} = external global i32", .{name});
    }
    try w.line("@g_mem_base = external global {s}", .{mem_base_ir_type});
    try w.line("@g_flag_k = external global i32", .{});
    try w.line("@g_flag_a = external global i32", .{});
    try w.line("@g_flag_b = external global i32", .{});
    try w.line("@g_flag_cf = external global i32", .{});
    try w.line("@g_cur_func = external global i32", .{});
    try w.line("@g_backedges = external global i32", .{});
    try w.line("@recomp_yield_hook = external global ptr", .{});
    try w.line("declare ptr @recomp_lookup(i32)", .{});
    try w.line("declare void @pe_recomp_unresolved(i32)", .{});
    try w.line("declare void @llvm.trap()", .{});
    try w.line("", .{});
}

/// `define void @sub_<VA8>() {`, the function symbol recomp32 expects.
pub fn emitFunctionHeader(w: *ir.Writer, va: u32) !void {
    var buf: [8]u8 = undefined;
    try w.line("define void @sub_{s}() {{", .{ir.va8(&buf, va)});
}

/// Entry block: one alloca per register and per status flag (all in the entry block, so
/// mem2reg can promote them), `g_cur_func` set to this function's VA (recomp_types.h RECOMP_ENTER),
/// each register loaded from its global, the guest memory base computed once (`%mem`, research
/// Pattern 2), then the flags unpacked and the branch to the start block (`flags.emitEntryUnpack`
/// ends the entry block).
pub fn emitEntry(w: *ir.Writer, start_va: u32) !void {
    try w.line("entry:", .{});
    for (reg_names) |name| {
        try w.line("  %r_{s} = alloca i32, align 4", .{name});
    }
    try flags.emitAllocas(w);
    try w.line("  store i32 {d}, ptr @g_cur_func, align 4", .{@as(i32, @bitCast(start_va))});
    for (reg_names) |name| {
        const t = w.tmp();
        try w.line("  %t{d} = load i32, ptr @g_{s}, align 4", .{ t, name });
        try w.line("  store i32 %t{d}, ptr %r_{s}, align 4", .{ t, name });
    }
    try w.line("  %mb = load {s}, ptr @g_mem_base, align 8", .{mem_base_ir_type});
    try w.line("  %mem = inttoptr {s} %mb to ptr", .{mem_base_ir_type});
    try flags.emitEntryUnpack(w, start_va);
}

/// Store every register from its alloca to its global, the first half of every exit and tail.
fn emitStoreRegs(w: *ir.Writer) !void {
    for (reg_names) |name| {
        const t = w.tmp();
        try w.line("  %t{d} = load i32, ptr %r_{s}, align 4", .{ t, name });
        try w.line("  store i32 %t{d}, ptr @g_{s}, align 4", .{ t, name });
    }
}

/// Load every register from its global into its alloca: the way a call's return picks them up.
fn emitLoadRegs(w: *ir.Writer) !void {
    for (reg_names) |name| {
        const t = w.tmp();
        try w.line("  %t{d} = load i32, ptr @g_{s}, align 4", .{ t, name });
        try w.line("  store i32 %t{d}, ptr %r_{s}, align 4", .{ t, name });
    }
}

/// Unpack the published flag word `@g_flag_a` into the six allocas, as `flags.emitEntryUnpack`
/// does, without the kind check: a callee publishes kind 8 at its `ret`.
fn emitLoadFlags(w: *ir.Writer) !void {
    const word = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_flag_a, align 4", .{word});
    for (flags.all_flags) |f| {
        const masked = w.tmp();
        try w.line("  %t{d} = and i32 %t{d}, {d}", .{ masked, word, @as(u32, 1) << flags.bitOf(f) });
        const bit = w.tmp();
        try w.line("  %t{d} = icmp ne i32 %t{d}, 0", .{ bit, masked });
        try w.line("  store i1 %t{d}, ptr %{s}, align 1", .{ bit, flags.name(f) });
    }
}

/// After a call returns: registers and flags from the callee's publication, then g_cur_func back
/// to this function (RECOMP_CALL restores the caller's value after the callee's RECOMP_ENTER).
fn emitReturnState(w: *ir.Writer, own_va: u32) !void {
    try emitLoadRegs(w);
    try emitLoadFlags(w);
    try w.line("  store i32 {d}, ptr @g_cur_func, align 4", .{@as(i32, @bitCast(own_va))});
}

/// Push the dummy return address at the new esp (RECOMP_CALL's PUSH32 of RECOMP_RETADDR).
fn emitPushRetAddr(w: *ir.Writer) !void {
    const old = w.tmp();
    try w.line("  %t{d} = load i32, ptr %r_esp, align 4", .{old});
    const new = w.tmp();
    try w.line("  %t{d} = sub i32 %t{d}, 4", .{ new, old });
    try w.line("  store i32 %t{d}, ptr %r_esp, align 4", .{new});
    const wide = w.tmp();
    try w.line("  %t{d} = zext i32 %t{d} to i64", .{ wide, new });
    const p = w.tmp();
    try w.line("  %t{d} = getelementptr i8, ptr %mem, i64 %t{d}", .{ p, wide });
    try w.line("  store i32 {d}, ptr %t{d}, align 1", .{ retaddr_ir, p });
}

/// Exit: store every register back to its global, publish the flags, then `ret void`.
/// The caller closes the function with `emitFunctionFooter`.
pub fn emitExit(w: *ir.Writer) !void {
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    try w.line("  ret void", .{});
}

/// Tail call to another function start: the same publication as an exit (registers, then the
/// flags), then `musttail` to `sub_<target>` and `ret void`. The callee reads the state from the
/// globals on its own entry, so nothing else crosses the call.
pub fn emitTail(w: *ir.Writer, target: u32) !void {
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    var buf: [8]u8 = undefined;
    try w.line("  musttail call void @sub_{s}()", .{ir.va8(&buf, target)});
    try w.line("  ret void", .{});
}

/// `declare void @sub_<VA8>()` for a tail or call target this module does not define.
pub fn emitDeclare(w: *ir.Writer, target: u32) !void {
    var buf: [8]u8 = undefined;
    try w.line("declare void @sub_{s}()", .{ir.va8(&buf, target)});
}

/// A direct `call rel32` to a function start (RECOMP_CALL): push the dummy return address, publish
/// registers and flags, call `sub_<callee>`, then pick up the callee's registers and flags.
pub fn emitCall(w: *ir.Writer, own_va: u32, callee_va: u32) !void {
    try emitPushRetAddr(w);
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    var buf: [8]u8 = undefined;
    try w.line("  call void @sub_{s}()", .{ir.va8(&buf, callee_va)});
    try emitReturnState(w, own_va);
}

/// Resolve `target` through `recomp_lookup`. A null answer branches to the unresolved report, and
/// the code after it continues in label `go<N>`. Returns the temporary that holds the pointer.
fn emitLookup(w: *ir.Writer, target: ir.Val) !u32 {
    const fn_t = w.tmp();
    try w.line("  %t{d} = call ptr @recomp_lookup(i32 {f})", .{ fn_t, target });
    const nul = w.tmp();
    try w.line("  %t{d} = icmp eq ptr %t{d}, null", .{ nul, fn_t });
    const unres = w.tmp();
    const go = w.tmp();
    try w.line("  br i1 %t{d}, label %unres{d}, label %go{d}", .{ nul, unres, go });
    try w.line("unres{d}:", .{unres});
    try emitUnresolved(w, target);
    try w.line("go{d}:", .{go});
    return fn_t;
}

/// An indirect `call` through a register or memory operand (RECOMP_ICALL): resolve the target
/// first (the operand is read before esp moves), then push, publish, call through the pointer and
/// pick up the callee's state.
pub fn emitIndirectCall(w: *ir.Writer, own_va: u32, target: ir.Val) !void {
    const fn_t = try emitLookup(w, target);
    try emitPushRetAddr(w);
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    try w.line("  call void %t{d}()", .{fn_t});
    try emitReturnState(w, own_va);
}

/// An indirect `jmp` that is not a table switch: publish, resolve, then `musttail` through the
/// pointer and `ret void`. Same contract as a direct tail (`emitTail`).
pub fn emitIndirectTail(w: *ir.Writer, target: ir.Val) !void {
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    const fn_t = try emitLookup(w, target);
    try w.line("  musttail call void %t{d}()", .{fn_t});
    try w.line("  ret void", .{});
}

/// The unresolved report: `pe_recomp_unresolved(target)` never returns (the host exits).
pub fn emitUnresolved(w: *ir.Writer, target: ir.Val) !void {
    try w.line("  call void @pe_recomp_unresolved(i32 {f})", .{target});
    try w.line("  unreachable", .{});
}

/// A table-form `jmp [table + idx*4]` (plan 05): switch over the table's in-function entries and
/// function starts (`targets`, sorted, distinct). Any other target value reaches the unresolved
/// report, never a jump to an arbitrary address.
pub fn emitSwitch(w: *ir.Writer, target: ir.Val, targets: []const u32) !void {
    const unres = w.tmp();
    try w.line("  switch i32 {f}, label %unres{d} [", .{ target, unres });
    var buf: [8]u8 = undefined;
    for (targets) |t| {
        try w.line("    i32 {d}, label %b_{s}", .{ @as(i32, @bitCast(t)), ir.va8(&buf, t) });
    }
    try w.line("  ]", .{});
    try w.line("unres{d}:", .{unres});
    try emitUnresolved(w, target);
}

/// A backward branch (recomp_types.h RECOMP_BACKEDGE): count it, and on every RECOMP_YIELD_EVERY-th
/// one (with a hook set) reset the count and hand the machine over. Registers go out and back
/// around the hook, as the header does; the flags are locals and need no publication.
pub fn emitBackEdge(w: *ir.Writer) !void {
    const old = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_backedges, align 4", .{old});
    const new = w.tmp();
    try w.line("  %t{d} = add i32 %t{d}, 1", .{ new, old });
    try w.line("  store i32 %t{d}, ptr @g_backedges, align 4", .{new});
    const due = w.tmp();
    try w.line("  %t{d} = icmp uge i32 %t{d}, {d}", .{ due, new, yield_every });
    const yh = w.tmp();
    const done = w.tmp();
    try w.line("  br i1 %t{d}, label %yh{d}, label %yd{d}", .{ due, yh, done });
    try w.line("yh{d}:", .{yh});
    const hook = w.tmp();
    try w.line("  %t{d} = load ptr, ptr @recomp_yield_hook, align 8", .{hook});
    const has = w.tmp();
    try w.line("  %t{d} = icmp ne ptr %t{d}, null", .{ has, hook });
    const yc = w.tmp();
    try w.line("  br i1 %t{d}, label %yc{d}, label %yd{d}", .{ has, yc, done });
    try w.line("yc{d}:", .{yc});
    try w.line("  store i32 0, ptr @g_backedges, align 4", .{});
    try emitStoreRegs(w);
    try w.line("  call void %t{d}()", .{hook});
    try emitLoadRegs(w);
    try w.line("  br label %yd{d}", .{done});
    try w.line("yd{d}:", .{done});
}

pub fn emitFunctionFooter(w: *ir.Writer) !void {
    try w.line("}}", .{});
}

/// Start label of a block at `va`, as `b_<VA8>:`.
pub fn emitBlockLabel(w: *ir.Writer, va: u32) !void {
    var buf: [8]u8 = undefined;
    try w.line("b_{s}:", .{ir.va8(&buf, va)});
}

test "profile emits the recomp32 header, entry and exit in order" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitPrelude(&w);
    try emitFunctionHeader(&w, 0x00401000);
    try emitEntry(&w, 0x00401000);
    try emitBlockLabel(&w, 0x00401000);
    try emitExit(&w);
    try emitFunctionFooter(&w);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "@g_eax = external global i32\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "@g_mem_base = external global i64\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "define void @sub_00401000() {\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "label %badkind_00401000, label %b_00401000\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "b_00401000:\n") != null);
    // Exit publishes the flags last: kind, packed word, zero, CF, then the return.
    try testing.expect(std.mem.indexOf(u8, t, "  store i32 8, ptr @g_flag_k, align 4\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "@g_flag_cf, align 4\n  ret void\n}\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "declare void @llvm.trap()\n") != null);
}

test "entry sets g_cur_func to the function VA before any register is read" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitEntry(&w, 0x00401000);
    const t = w.text();
    const cur = std.mem.indexOf(u8, t, "store i32 4198400, ptr @g_cur_func") orelse return error.TestUnexpectedResult;
    const first_load = std.mem.indexOf(u8, t, "load i32, ptr @g_eax") orelse return error.TestUnexpectedResult;
    try testing.expect(cur < first_load);
}

test "call: pushes the dummy return address, publishes, calls the callee, reloads and restores g_cur_func" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitCall(&w, 0x00401000, 0x00401020);
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "store i32 -559087616, ptr %t") != null);
    try testing.expect(std.mem.indexOf(u8, t, "  call void @sub_00401020()\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "store i32 4198400, ptr @g_cur_func") != null);
}

test "switch: one case per target, the default is the unresolved report" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitSwitch(&w, .{ .tmp = 3 }, &.{ 0x00401010, 0x00401020 });
    const t = w.text();
    try testing.expect(std.mem.indexOf(u8, t, "switch i32 %t3, label %unres0 [\n    i32 4198416, label %b_00401010\n    i32 4198432, label %b_00401020\n  ]\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "call void @pe_recomp_unresolved(i32 %t3)\n  unreachable\n") != null);
}
