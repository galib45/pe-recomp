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

/// Declarations every lifted module needs. Unused externals are harmless.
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
    try w.line("declare void @llvm.trap()", .{});
    try w.line("", .{});
}

/// `define void @sub_<VA8>() {`, the function symbol recomp32 expects.
pub fn emitFunctionHeader(w: *ir.Writer, va: u32) !void {
    var buf: [8]u8 = undefined;
    try w.line("define void @sub_{s}() {{", .{ir.va8(&buf, va)});
}

/// Entry block: one alloca per register and per status flag (all in the entry block, so
/// mem2reg can promote them), each register loaded from its global, the guest memory base
/// computed once (`%mem`, research Pattern 2), then the flags unpacked and the branch to the
/// start block (`flags.emitEntryUnpack` ends the entry block).
pub fn emitEntry(w: *ir.Writer, start_va: u32) !void {
    try w.line("entry:", .{});
    for (reg_names) |name| {
        try w.line("  %r_{s} = alloca i32, align 4", .{name});
    }
    try flags.emitAllocas(w);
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

/// `declare void @sub_<VA8>()` for a tail target this module does not define.
pub fn emitDeclare(w: *ir.Writer, target: u32) !void {
    var buf: [8]u8 = undefined;
    try w.line("declare void @sub_{s}()", .{ir.va8(&buf, target)});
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
