//! Guest setjmp/longjmp (config `[setjmp]`). A lifted function runs on the host stack, so a guest longjmp
//! must unwind that stack too. The two guest routines get bodies that call `runtime/pe_recomp_setjmp.c`,
//! and each direct call to the guest setjmp gets a landing pad: a host `_setjmp` made in the lifted
//! function itself. The runtime longjmps to it with the guest registers already in the globals, and the
//! code goes on after the call the way it does after any call.
//!
//! A function with a landing pad drops its frames on every return path. It never tail-calls by `musttail`:
//! the callee would run with the frame's storage gone while the guest may still longjmp to it (a jump to
//! longjmp itself is the common case). Its tail jumps are plain calls, then the frames are dropped.

const std = @import("std");
const testing = std.testing;
const ir = @import("ir.zig");
const cfg_mod = @import("cfg.zig");
const flags = @import("flags.zig");
const profile = @import("profile_recomp32.zig");
const x86 = @import("x86.zig");

/// The jmp_buf layout and register use of the guest's pair. Each has its two functions in the runtime.
pub const Convention = enum { watcom };

/// The guest's pair. VAs are in the emitted coordinates.
pub const Config = struct { setjmp: u32, longjmp: u32, convention: Convention };

/// What the module writer carries: the config, and the landing pads of the function being emitted.
pub const State = struct {
    config: ?Config = null,
    sites: u32 = 0,
    next: u32 = 0,

    /// True when `d` is a direct call to the guest setjmp.
    pub fn isSite(self: State, d: *const cfg_mod.Decoded) bool {
        const c = self.config orelse return false;
        return x86.isDirectCall(&d.insn) and d.insn.branch_target == c.setjmp;
    }

    /// Start a function: count its landing pads.
    pub fn begin(self: *State, g: *const cfg_mod.Cfg) void {
        self.sites = 0;
        self.next = 0;
        if (self.config == null) return;
        for (g.blocks) |blk| {
            for (blk.insns) |*d| {
                if (self.isSite(d)) self.sites += 1;
            }
        }
    }
};

/// Storage of one landing pad: struct pe_recomp_sj_frame, whose size the runtime checks against this.
const frame_bytes = 1024;

/// Module-level declares, written only when the config has the pair.
pub fn emitDeclares(w: *ir.Writer) !void {
    const c = w.sj.config orelse return;
    try w.line("declare ptr @pe_recomp_sj_save()", .{});
    try w.line("declare void @pe_recomp_sj_restore(ptr)", .{});
    try w.line("declare void @pe_recomp_sj_push(ptr, i32)", .{});
    // The second argument is the Windows CRT's frame pointer: null means no SEH unwind. Others ignore it.
    try w.line("declare i32 @_setjmp(ptr, ptr) returns_twice", .{});
    try w.line("declare void @pe_recomp_{s}_setjmp()", .{@tagName(c.convention)});
    try w.line("declare void @pe_recomp_{s}_longjmp() noreturn", .{@tagName(c.convention)});
}

/// Write the replaced body when `va` is one of the pair. Returns false when it is neither.
pub fn emitBody(w: *ir.Writer, va: u32) !bool {
    const c = w.sj.config orelse return false;
    if (va != c.setjmp and va != c.longjmp) return false;
    const name = @tagName(c.convention);
    try w.line("; function 0x{X:0>8}", .{va});
    try profile.emitFunctionHeader(w, va);
    if (va == c.setjmp) {
        try w.line("  call void @pe_recomp_{s}_setjmp()", .{name});
        try w.line("  ret void", .{});
    } else {
        try w.line("  call void @pe_recomp_{s}_longjmp() noreturn", .{name});
        try w.line("  unreachable", .{});
    }
    try profile.emitFunctionFooter(w);
    return true;
}

/// Entry block of a function with landing pads: the frames' storage and the frame list as the caller had it.
pub fn emitEntry(w: *ir.Writer) !void {
    if (w.sj.sites == 0) return;
    for (0..w.sj.sites) |k| try w.line("  %sj_frame{d} = alloca [{d} x i8], align 16", .{ k, frame_bytes });
    try w.line("  %sj_head = call ptr @pe_recomp_sj_save()", .{});
}

/// Before every `ret void` of a function with landing pads: drop its frames.
pub fn emitLeave(w: *ir.Writer) !void {
    if (w.sj.sites == 0) return;
    try w.line("  call void @pe_recomp_sj_restore(ptr %sj_head)", .{});
}

/// How this function's tail calls are written (see the file comment).
pub fn tailCall(w: *const ir.Writer) []const u8 {
    return if (w.sj.sites == 0) "musttail call" else "call";
}

/// A direct call to the guest setjmp. `ret` is the VA after the call. It is pushed as the return address
/// in place of the dummy, so the guest's buffer names the call it returns to.
pub fn emitSite(w: *ir.Writer, own_va: u32, callee_va: u32, ret: u32) !void {
    const k = w.sj.next;
    w.sj.next += 1;
    const ret_ir: i32 = @bitCast(ret);
    try profile.emitPushRet(w, ret_ir);
    try profile.emitStoreRegs(w);
    try flags.emitPublish(w);
    try w.line("  call void @pe_recomp_sj_push(ptr %sj_frame{d}, i32 {d})", .{ k, ret_ir });
    const r = w.tmp();
    try w.line("  %t{d} = call i32 @_setjmp(ptr %sj_frame{d}, ptr null) returns_twice", .{ r, k });
    const first = w.tmp();
    try w.line("  %t{d} = icmp eq i32 %t{d}, 0", .{ first, r });
    try w.line("  br i1 %t{d}, label %sjcall{d}, label %sjback{d}", .{ first, k, k });
    try w.line("sjcall{d}:", .{k});
    var buf: [32]u8 = undefined;
    try w.line("  call void @{s}()", .{w.callees.symbol(&buf, callee_va)});
    try w.line("  br label %sjnext{d}", .{k});
    // Back from a longjmp. The locals no global holds are unknown here, so they start as at an entry.
    try w.line("sjback{d}:", .{k});
    try w.line("  store i1 false, ptr %df, align 1", .{});
    if (w.x87_cc) try w.line("  store i32 0, ptr %x87_cc, align 4", .{});
    try w.line("  br label %sjnext{d}", .{k});
    try w.line("sjnext{d}:", .{k});
    try profile.emitReturnState(w, own_va);
}

test "setjmp: without a config nothing is written and a tail stays musttail" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    try emitDeclares(&w);
    try emitEntry(&w);
    try emitLeave(&w);
    try testing.expect(!try emitBody(&w, 0x00401000));
    try testing.expectEqualStrings("", w.text());
    try testing.expectEqualStrings("musttail call", tailCall(&w));
}

test "setjmp: every return path of a function with a landing pad drops its frames, and no tail is musttail" {
    var w = ir.Writer.init(testing.allocator);
    defer w.deinit();
    w.sj = .{ .config = .{ .setjmp = 0x00402000, .longjmp = 0x00402040, .convention = .watcom }, .sites = 1 };
    try profile.emitExit(&w);
    try profile.emitTail(&w, 0x00401000);
    try profile.emitIndirectTail(&w, .{ .konst = 1 });
    try profile.emitSwitch(&w, .{ .konst = 1 }, &.{0x00401000});
    const t = w.text();
    const rets = std.mem.count(u8, t, "  ret void\n");
    try testing.expectEqual(@as(usize, 5), rets);
    try testing.expectEqual(rets, std.mem.count(u8, t, "  call void @pe_recomp_sj_restore(ptr %sj_head)\n  ret void\n"));
    try testing.expect(std.mem.indexOf(u8, t, "musttail") == null);
}
