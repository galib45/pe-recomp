const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const flags = @import("flags.zig");
const setjmp = @import("setjmp.zig");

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
///   declare ptr @recomp_lookup_manual(i32)    recomp_types.h:1314 `recomp_func_t recomp_lookup_manual(uint32_t va);`
///   declare ptr @recomp_lookup_import(i32)    recomp_types.h:1315 `recomp_func_t recomp_lookup_import(uint32_t va);`
///   @recomp_is_import (ptr)                   recomp_types.h:1322 `RECOMP_WEAK int (*recomp_is_import)(uint32_t va)`
/// Interop addition, not in recomp_types.h (Phase 4 plan 05, Phase 6 plan 02): `pe_recomp_unresolved`
/// reports an indirect target that no lookup answers. The header's RECOMP_ICALL logs `ICALL: unresolved`
/// and continues with eax = 0 (recomp_types.h:1490-1493); the lifted code does the same, so the report
/// returns and the IR goes on after it. The host decides whether the report returns (harness.c).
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
    try w.line("@recomp_is_import = external global ptr", .{});
    try w.line("declare ptr @recomp_lookup_manual(i32)", .{});
    try w.line("declare ptr @recomp_lookup(i32)", .{});
    try w.line("declare ptr @recomp_lookup_import(i32)", .{});
    try w.line("declare void @pe_recomp_unresolved(i32)", .{});
    // The entry guard's status word (plan 06-08b, D-20): runtime/pe_recomp_rt.c, a port of recomp_eflags.
    try w.line("declare i32 @pe_recomp_entry_word(i32, i32, i32, i32)", .{});
    try w.line("declare void @llvm.trap()", .{});
    try w.line("", .{});
}

/// Read the host's fs base (recomp_types.h FS_BASE: `extern RECOMP_HOSTDATA uint32_t g_fs_base;`), a
/// guest address. The host may move it, so each access reads it again.
pub fn emitFsBase(w: *ir.Writer) !ir.Val {
    const t = w.tmp();
    try w.line("  %t{d} = load i32, ptr @g_fs_base, align 4", .{t});
    return .{ .tmp = t };
}

/// Declare `@g_fs_base` at the end of a module that reads it; a module that does not is unchanged.
pub fn emitFsBaseDeclare(w: *ir.Writer) !void {
    if (std.mem.indexOf(u8, w.text(), "ptr @g_fs_base,") == null) return;
    try w.line("@g_fs_base = external global i32", .{});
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
/// ends the entry block). `trace` (plan 06-06) adds the `--trace-enter` call after the flags are read in
/// (see `flags.emitEntryUnpack`); its declaration is `emitTraceDeclare`.
pub fn emitEntry(w: *ir.Writer, start_va: u32, whole: bool, trace: bool) !void {
    try w.line("entry:", .{});
    for (reg_names) |name| {
        try w.line("  %r_{s} = alloca i32, align 4", .{name});
    }
    try flags.emitAllocas(w);
    if (w.x87_cc) {
        try w.line("  %x87_cc = alloca i32, align 4", .{});
        try w.line("  store i32 0, ptr %x87_cc, align 4", .{});
    }
    try setjmp.emitEntry(w);
    try w.line("  store i32 {d}, ptr @g_cur_func, align 4", .{@as(i32, @bitCast(start_va))});
    for (reg_names) |name| {
        const t = w.tmp();
        try w.line("  %t{d} = load i32, ptr @g_{s}, align 4", .{ t, name });
        try w.line("  store i32 %t{d}, ptr %r_{s}, align 4", .{ t, name });
    }
    try w.line("  %mb = load {s}, ptr @g_mem_base, align 8", .{mem_base_ir_type});
    try w.line("  %mem = inttoptr {s} %mb to ptr", .{mem_base_ir_type});
    try flags.emitEntryUnpack(w, start_va, whole, trace);
}

/// Whole-program units only (plan 06-03): the trap call every trapped instruction and the entry
/// kind guard use. It never returns, so each caller ends its block with `unreachable`.
pub fn emitTrapDeclare(w: *ir.Writer) !void {
    try w.line("declare void @pe_recomp_trap(i32, ptr) noreturn", .{});
}

/// `lift --all --trace-enter` only (plan 06-06): the entry trace hook, `recomp_trace_enter(uint32_t va)`
/// (recomp_types.h:1552, RECOMP_TRACE builds). The game's trace build (calltrace.c) defines it. Units
/// without the option never declare it, so their text does not change.
pub fn emitTraceDeclare(w: *ir.Writer) !void {
    try w.line("declare void @recomp_trace_enter(i32)", .{});
}

/// Store every register from its alloca to its global, the first half of every exit and tail.
pub fn emitStoreRegs(w: *ir.Writer) !void {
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
pub fn emitReturnState(w: *ir.Writer, own_va: u32) !void {
    try emitLoadRegs(w);
    try emitLoadFlags(w);
    try w.line("  store i32 {d}, ptr @g_cur_func, align 4", .{@as(i32, @bitCast(own_va))});
}

/// Push the dummy return address at the new esp (RECOMP_CALL's PUSH32 of RECOMP_RETADDR).
fn emitPushRetAddr(w: *ir.Writer) !void {
    try emitPushRet(w, retaddr_ir);
}

/// Push `ret` at the new esp.
pub fn emitPushRet(w: *ir.Writer, ret: i32) !void {
    const old = w.tmp();
    try w.line("  %t{d} = load i32, ptr %r_esp, align 4", .{old});
    const new = w.tmp();
    try w.line("  %t{d} = sub i32 %t{d}, 4", .{ new, old });
    try w.line("  store i32 %t{d}, ptr %r_esp, align 4", .{new});
    const wide = w.tmp();
    try w.line("  %t{d} = zext i32 %t{d} to i64", .{ wide, new });
    const p = w.tmp();
    try w.line("  %t{d} = getelementptr i8, ptr %mem, i64 %t{d}", .{ p, wide });
    try w.line("  store i32 {d}, ptr %t{d}, align 1", .{ ret, p });
}

/// Exit: store every register back to its global, publish the flags, then `ret void`.
/// The caller closes the function with `emitFunctionFooter`.
pub fn emitExit(w: *ir.Writer) !void {
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    try setjmp.emitLeave(w);
    try w.line("  ret void", .{});
}

/// Tail call to another function start: the same publication as an exit (registers, then the
/// flags), then `musttail` to `sub_<target>` and `ret void`. The callee reads the state from the
/// globals on its own entry, so nothing else crosses the call.
pub fn emitTail(w: *ir.Writer, target: u32) !void {
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    var buf: [32]u8 = undefined;
    try w.line("  {s} void @{s}()", .{ setjmp.tailCall(w), w.callees.symbol(&buf, target) });
    try setjmp.emitLeave(w);
    try w.line("  ret void", .{});
}

/// `declare void @<callee>()` for a tail or call target this module does not define. The name is
/// `sub_<VA8>`, or `__wrap_sub_<VA8>` for a wrapped function (plan 06-05).
pub fn emitDeclare(w: *ir.Writer, target: u32) !void {
    var buf: [32]u8 = undefined;
    try w.line("declare void @{s}()", .{w.callees.symbol(&buf, target)});
}

/// A direct `call rel32` to a function start (RECOMP_CALL): push the dummy return address, publish
/// registers and flags, call the callee (`sub_<VA8>`, or `__wrap_sub_<VA8>` for a wrapped function
/// this module does not define), then pick up the callee's registers and flags.
pub fn emitCall(w: *ir.Writer, own_va: u32, callee_va: u32) !void {
    try emitPushRetAddr(w);
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    var buf: [32]u8 = undefined;
    try w.line("  call void @{s}()", .{w.callees.symbol(&buf, callee_va)});
    try emitReturnState(w, own_va);
}

/// The blocks `emitResolve` leaves for its caller: `unres<unres>` is the miss block, which the caller
/// writes first, and `go<go>` holds the answer `fn_t` (a pointer the caller calls or jumps to).
const Resolved = struct { fn_t: u32, unres: u32, go: u32 };

/// Resolve `target` in the order of recomp_resolve (recomp_types.h:1334-1349): the import check first
/// (`recomp_is_import`, then `recomp_lookup_import` on a true answer), then `recomp_lookup_manual`,
/// then the dispatch table `recomp_lookup`, then `recomp_lookup_import` as the fallback. A null final
/// answer branches to the miss block; every other answer joins in `rhit<N>` and branches to `go<N>`.
/// Each block that branches to the join is labelled, so the phi can name it.
fn emitResolve(w: *ir.Writer, target: ir.Val) !Resolved {
    const hook = w.tmp();
    const has = w.tmp();
    const b_test = w.tmp();
    const b_imp = w.tmp();
    const b_man = w.tmp();
    const b_dis = w.tmp();
    const b_fb = w.tmp();
    const b_hit = w.tmp();
    const unres = w.tmp();
    const go = w.tmp();
    try w.line("  %t{d} = load ptr, ptr @recomp_is_import, align 8", .{hook});
    try w.line("  %t{d} = icmp ne ptr %t{d}, null", .{ has, hook });
    try w.line("  br i1 %t{d}, label %rtest{d}, label %rman{d}", .{ has, b_test, b_man });
    try w.line("rtest{d}:", .{b_test});
    const claim = w.tmp();
    try w.line("  %t{d} = call i32 %t{d}(i32 {f})", .{ claim, hook, target });
    const is_imp = w.tmp();
    try w.line("  %t{d} = icmp ne i32 %t{d}, 0", .{ is_imp, claim });
    try w.line("  br i1 %t{d}, label %rimp{d}, label %rman{d}", .{ is_imp, b_imp, b_man });
    try w.line("rimp{d}:", .{b_imp});
    const f_imp = w.tmp();
    try w.line("  %t{d} = call ptr @recomp_lookup_import(i32 {f})", .{ f_imp, target });
    try w.line("  br label %rhit{d}", .{b_hit});
    try w.line("rman{d}:", .{b_man});
    const f_man = w.tmp();
    try w.line("  %t{d} = call ptr @recomp_lookup_manual(i32 {f})", .{ f_man, target });
    const man_nul = w.tmp();
    try w.line("  %t{d} = icmp eq ptr %t{d}, null", .{ man_nul, f_man });
    try w.line("  br i1 %t{d}, label %rdis{d}, label %rhit{d}", .{ man_nul, b_dis, b_hit });
    try w.line("rdis{d}:", .{b_dis});
    const f_dis = w.tmp();
    try w.line("  %t{d} = call ptr @recomp_lookup(i32 {f})", .{ f_dis, target });
    const dis_nul = w.tmp();
    try w.line("  %t{d} = icmp eq ptr %t{d}, null", .{ dis_nul, f_dis });
    try w.line("  br i1 %t{d}, label %rfb{d}, label %rhit{d}", .{ dis_nul, b_fb, b_hit });
    try w.line("rfb{d}:", .{b_fb});
    const f_fb = w.tmp();
    try w.line("  %t{d} = call ptr @recomp_lookup_import(i32 {f})", .{ f_fb, target });
    try w.line("  br label %rhit{d}", .{b_hit});
    try w.line("rhit{d}:", .{b_hit});
    const fn_t = w.tmp();
    try w.line("  %t{d} = phi ptr [ %t{d}, %rimp{d} ], [ %t{d}, %rman{d} ], [ %t{d}, %rdis{d} ], [ %t{d}, %rfb{d} ]", .{
        fn_t, f_imp, b_imp, f_man, b_man, f_dis, b_dis, f_fb, b_fb,
    });
    const nul = w.tmp();
    try w.line("  %t{d} = icmp eq ptr %t{d}, null", .{ nul, fn_t });
    try w.line("  br i1 %t{d}, label %unres{d}, label %go{d}", .{ nul, unres, go });
    return .{ .fn_t = fn_t, .unres = unres, .go = go };
}

/// An indirect `call` through a register or memory operand (RECOMP_ICALL): resolve the target
/// first (the operand is read before esp moves). A miss logs the target and goes on as the header
/// does (recomp_types.h:1486-1494): nothing is pushed, nothing is called, eax is zero, and the
/// registers and flags stay as they are. A hit pushes, publishes, calls through the pointer and
/// picks up the callee's state. Both paths join at `cont<N>`. The miss does not reload: a reload
/// would bring the stale globals back into the registers the miss left alone.
pub fn emitIndirectCall(w: *ir.Writer, own_va: u32, target: ir.Val) !void {
    const r = try emitResolve(w, target);
    const cont = w.tmp();
    try w.line("unres{d}:", .{r.unres});
    try emitUnresolved(w, target);
    try w.line("  store i32 0, ptr %r_eax, align 4", .{});
    try w.line("  store i32 0, ptr @g_eax, align 4", .{});
    try w.line("  br label %cont{d}", .{cont});
    try w.line("go{d}:", .{r.go});
    try emitPushRetAddr(w);
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    try w.line("  call void %t{d}()", .{r.fn_t});
    try emitReturnState(w, own_va);
    try w.line("  br label %cont{d}", .{cont});
    try w.line("cont{d}:", .{cont});
}

/// An indirect `jmp` that is not a table switch: publish, resolve, then `musttail` through the
/// pointer and `ret void`. Same contract as a direct tail (`emitTail`). A miss has no callee to
/// enter: the report returns and the function returns, with the state it already published.
pub fn emitIndirectTail(w: *ir.Writer, target: ir.Val) !void {
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    const r = try emitResolve(w, target);
    try w.line("unres{d}:", .{r.unres});
    try emitUnresolved(w, target);
    try setjmp.emitLeave(w);
    try w.line("  ret void", .{});
    try w.line("go{d}:", .{r.go});
    try w.line("  {s} void %t{d}()", .{ setjmp.tailCall(w), r.fn_t });
    try setjmp.emitLeave(w);
    try w.line("  ret void", .{});
}

/// The unresolved report: `pe_recomp_unresolved(target)`. The host logs the target and returns (the
/// header's RECOMP_ICALL goes on the same way), so each caller writes its own continuation after it.
/// Whether the host exits instead is the host's choice (test/lift/harness.c).
pub fn emitUnresolved(w: *ir.Writer, target: ir.Val) !void {
    try w.line("  call void @pe_recomp_unresolved(i32 {f})", .{target});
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
    // The default is a transfer out of the function, so it publishes like an exit (the switch has no
    // publication of its own), then reports and returns.
    try w.line("unres{d}:", .{unres});
    try emitStoreRegs(w);
    try flags.emitPublish(w);
    try emitUnresolved(w, target);
    try setjmp.emitLeave(w);
    try w.line("  ret void", .{});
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
    try emitEntry(&w, 0x00401000, false, false);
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
    try emitEntry(&w, 0x00401000, false, false);
    const t = w.text();
    const cur = std.mem.indexOf(u8, t, "store i32 4198400, ptr @g_cur_func") orelse return error.TestUnexpectedResult;
    const first_load = std.mem.indexOf(u8, t, "load i32, ptr @g_eax") orelse return error.TestUnexpectedResult;
    try testing.expect(cur < first_load);
}

test "callee names: a wrapped callee this unit does not define is __wrap_sub_ in a call, a tail and a declare; its defining unit keeps sub_" {
    const gpa = testing.allocator;
    var outside = ir.Writer.init(gpa);
    defer outside.deinit();
    outside.callees = .{ .wrapped = &.{0x00402000}, .defined = &.{0x00401000} };
    try emitCall(&outside, 0x00401000, 0x00402000);
    try emitTail(&outside, 0x00402000);
    try emitDeclare(&outside, 0x00402000);
    const t = outside.text();
    try testing.expect(std.mem.indexOf(u8, t, "  call void @__wrap_sub_00402000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "  musttail call void @__wrap_sub_00402000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "declare void @__wrap_sub_00402000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "@sub_00402000") == null);

    var inside = ir.Writer.init(gpa);
    defer inside.deinit();
    inside.callees = .{ .wrapped = &.{0x00402000}, .defined = &.{ 0x00401000, 0x00402000 } };
    try emitCall(&inside, 0x00401000, 0x00402000);
    try testing.expect(std.mem.indexOf(u8, inside.text(), "  call void @sub_00402000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, inside.text(), "__wrap_") == null);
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
    // The default publishes (the last store of the publication is the carry flag), reports, and returns.
    try testing.expect(std.mem.indexOf(u8, t, "@g_flag_cf, align 4\n  call void @pe_recomp_unresolved(i32 %t3)\n  ret void\n") != null);
}

test "indirect call: a miss logs the target, zeroes eax, pushes nothing and joins without a reload" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitIndirectCall(&w, 0x00401000, .{ .tmp = 5 });
    const t = w.text();
    // The miss block: the report, eax zero in the local and the global, then the join.
    try testing.expect(std.mem.indexOf(u8, t, "call void @pe_recomp_unresolved(i32 %t5)\n  store i32 0, ptr %r_eax, align 4\n  store i32 0, ptr @g_eax, align 4\n  br label %cont") != null);
    // The hit block comes after the miss block, and holds the push and the call.
    const report = std.mem.indexOf(u8, t, "@pe_recomp_unresolved") orelse return error.TestUnexpectedResult;
    const go = std.mem.indexOf(u8, t, "\ngo") orelse return error.TestUnexpectedResult;
    const push = std.mem.indexOf(u8, t, "store i32 -559087616, ptr %t") orelse return error.TestUnexpectedResult;
    const call = std.mem.indexOf(u8, t, "  call void %t") orelse return error.TestUnexpectedResult;
    try testing.expect(report < go and go < push and push < call);
    try testing.expect(std.mem.indexOf(u8, t, "\ncont") != null);
}

test "indirect tail: publishes before the lookup, and a miss reports then returns" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitIndirectTail(&w, .{ .tmp = 5 });
    const t = w.text();
    const publish = std.mem.indexOf(u8, t, "@g_flag_cf, align 4\n") orelse return error.TestUnexpectedResult;
    const lookup = std.mem.indexOf(u8, t, "call i32 %t") orelse return error.TestUnexpectedResult;
    try testing.expect(publish < lookup);
    try testing.expect(std.mem.indexOf(u8, t, "call void @pe_recomp_unresolved(i32 %t5)\n  ret void\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "  musttail call void %t") != null);
}

test "resolve: the import check comes first, then manual, dispatch and the import fallback" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    _ = try emitResolve(&w, .{ .tmp = 3 });
    const t = w.text();
    const imp_check = std.mem.indexOf(u8, t, "load ptr, ptr @recomp_is_import") orelse return error.TestUnexpectedResult;
    const claim = std.mem.indexOf(u8, t, "call i32 %t") orelse return error.TestUnexpectedResult;
    const import_first = std.mem.indexOf(u8, t, "call ptr @recomp_lookup_import") orelse return error.TestUnexpectedResult;
    const manual = std.mem.indexOf(u8, t, "call ptr @recomp_lookup_manual") orelse return error.TestUnexpectedResult;
    const dispatch = std.mem.indexOf(u8, t, "call ptr @recomp_lookup(") orelse return error.TestUnexpectedResult;
    const fallback = std.mem.lastIndexOf(u8, t, "call ptr @recomp_lookup_import") orelse return error.TestUnexpectedResult;
    try testing.expect(imp_check < claim and claim < import_first and import_first < manual);
    try testing.expect(manual < dispatch and dispatch < fallback);
    // The four answers join in one phi, and a null final answer branches to the miss block.
    try testing.expect(std.mem.indexOf(u8, t, "phi ptr [ %t") != null);
    try testing.expect(std.mem.indexOf(u8, t, ", label %unres") != null);
}
