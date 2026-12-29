//! Guest setjmp/longjmp through `lift --all` (config `[setjmp]`), linked and run against the native CPU.
//! The guest routines here are written for the test, with the Watcom buffer layout, so the native oracle
//! runs the same image and its result is the expected one.

const std = @import("std");
const testing = std.testing;
const corpus = @import("corpus.zig");
const config = @import("../config/config.zig");

const setjmp_va = 0x00401110;
const longjmp_va = 0x00401130;
const config_text = std.fmt.comptimePrint(
    "[setjmp]\nsetjmp = 0x{X}\nlongjmp = 0x{X}\nconvention = \"watcom\"\n",
    .{ setjmp_va, longjmp_va },
);

// The fixture, at 0x00401000. It covers: a throw through nested calls; a handler that saves the outer
// buffer, reuses it and puts it back (`nested`); a setjmp caller that leaves by a tail jump (`tailer`);
// a tail jump to longjmp from the function that owns the landing pad (`back`); one landing pad resumed
// several times; and value 0, which arrives as 1. The registers clobbered in between must come back.
//
// main:
//   sub esp, 0x60
//   mov dword ptr [esp+0x40], 0
//   mov dword ptr [esp+0x44], 0
//   mov eax, esp
//   call setjmp
//   cmp eax, 0
//   jne back
//   mov ebx, 0x11111111
//   mov ecx, 0x22222222
//   mov edx, 0x33333333
//   mov esi, 0x44444444
//   mov edi, 0x55555555
//   mov ebp, esp
//   call tailer
//   mov eax, ebp
//   call nested
//   mov eax, 0xBAD
//   add esp, 0x60
//   ret
// back:
//   add dword ptr [esp+0x44], eax
//   inc dword ptr [esp+0x40]
//   cmp dword ptr [esp+0x40], 4
//   jae done
//   xor ebx, ebx
//   mov eax, esp
//   mov edx, 0
//   sub esp, 0x20
//   jmp longjmp
// done:
//   mov eax, [esp+0x44]
//   shl eax, 8
//   add eax, [esp+0x40]
//   lea esp, [esp+0x60]
//   ret
// tailer:
//   sub esp, 0x30
//   mov eax, esp
//   call setjmp
//   add esp, 0x30
//   jmp leaf
// leaf:
//   add eax, 5
//   ret
// nested:
//   push ebp
//   mov ebp, esp
//   sub esp, 0x30
//   push eax
//   mov esi, eax
//   lea edi, [ebp-0x30]
//   mov ecx, 12
//   rep movsd
//   mov eax, [esp]
//   call setjmp
//   test eax, eax
//   jne caught
//   mov ecx, 5
//   mov eax, [esp]
//   call deep
// caught:
//   lea esi, [ebp-0x30]
//   mov edi, [esp]
//   mov ecx, 12
//   mov edx, eax
//   rep movsd
//   mov eax, [esp]
//   add edx, 0x100
//   call longjmp
//   mov eax, 0xBAD
//   leave
//   ret
// deep:
//   push ebx
//   dec ecx
//   jz throw
//   call deep
//   pop ebx
//   ret
// throw:
//   mov edx, 7
//   jmp longjmp
// setjmp:
//   mov [eax], ebx
//   mov [eax+4], ecx
//   mov [eax+8], edx
//   mov [eax+0xc], esi
//   mov [eax+0x10], edi
//   mov [eax+0x14], ebp
//   pop dword ptr [eax+0x18]
//   mov [eax+0x1c], esp
//   push dword ptr [eax+0x18]
//   sub eax, eax
//   ret
// longjmp:
//   mov esp, [eax+0x1c]
//   push dword ptr [eax+0x18]
//   or edx, edx
//   jne 1f
//   inc edx
// 1:
//   push edx
//   mov ebx, [eax]
//   mov ecx, [eax+4]
//   mov esi, [eax+0xc]
//   mov edi, [eax+0x10]
//   mov ebp, [eax+0x14]
//   mov edx, [eax+8]
//   pop eax
//   ret
const code = [_]u8{
    0x83, 0xEC, 0x60, 0xC7, 0x44, 0x24, 0x40, 0x00, 0x00, 0x00, 0x00, 0xC7, 0x44, 0x24, 0x44, 0x00,
    0x00, 0x00, 0x00, 0x89, 0xE0, 0xE8, 0xF6, 0x00, 0x00, 0x00, 0x83, 0xF8, 0x00, 0x75, 0x30, 0xBB,
    0x11, 0x11, 0x11, 0x11, 0xB9, 0x22, 0x22, 0x22, 0x22, 0xBA, 0x33, 0x33, 0x33, 0x33, 0xBE, 0x44,
    0x44, 0x44, 0x44, 0xBF, 0x55, 0x55, 0x55, 0x55, 0x89, 0xE5, 0xE8, 0x41, 0x00, 0x00, 0x00, 0x89,
    0xE8, 0xE8, 0x5A, 0x00, 0x00, 0x00, 0xB8, 0xAD, 0x0B, 0x00, 0x00, 0x83, 0xC4, 0x60, 0xC3, 0x01,
    0x44, 0x24, 0x44, 0xFF, 0x44, 0x24, 0x40, 0x83, 0x7C, 0x24, 0x40, 0x04, 0x73, 0x11, 0x31, 0xDB,
    0x89, 0xE0, 0xBA, 0x00, 0x00, 0x00, 0x00, 0x83, 0xEC, 0x20, 0xE9, 0xC1, 0x00, 0x00, 0x00, 0x8B,
    0x44, 0x24, 0x44, 0xC1, 0xE0, 0x08, 0x03, 0x44, 0x24, 0x40, 0x8D, 0x64, 0x24, 0x60, 0xC3, 0x90,
    0x83, 0xEC, 0x30, 0x89, 0xE0, 0xE8, 0x86, 0x00, 0x00, 0x00, 0x83, 0xC4, 0x30, 0xEB, 0x01, 0x90,
    0x83, 0xC0, 0x05, 0xC3, 0x8D, 0x74, 0x26, 0x00, 0x2E, 0x8D, 0xB4, 0x26, 0x00, 0x00, 0x00, 0x00,
    0x55, 0x89, 0xE5, 0x83, 0xEC, 0x30, 0x50, 0x89, 0xC6, 0x8D, 0x7D, 0xD0, 0xB9, 0x0C, 0x00, 0x00,
    0x00, 0xF3, 0xA5, 0x8B, 0x04, 0x24, 0xE8, 0x55, 0x00, 0x00, 0x00, 0x85, 0xC0, 0x75, 0x0D, 0xB9,
    0x05, 0x00, 0x00, 0x00, 0x8B, 0x04, 0x24, 0xE8, 0x24, 0x00, 0x00, 0x00, 0x8D, 0x75, 0xD0, 0x8B,
    0x3C, 0x24, 0xB9, 0x0C, 0x00, 0x00, 0x00, 0x89, 0xC2, 0xF3, 0xA5, 0x8B, 0x04, 0x24, 0x81, 0xC2,
    0x00, 0x01, 0x00, 0x00, 0xE8, 0x47, 0x00, 0x00, 0x00, 0xB8, 0xAD, 0x0B, 0x00, 0x00, 0xC9, 0xC3,
    0x53, 0x49, 0x74, 0x07, 0xE8, 0xF7, 0xFF, 0xFF, 0xFF, 0x5B, 0xC3, 0xBA, 0x07, 0x00, 0x00, 0x00,
    0xEB, 0x2E, 0x8D, 0xB6, 0x00, 0x00, 0x00, 0x00, 0x2E, 0x8D, 0xB4, 0x26, 0x00, 0x00, 0x00, 0x00,
    0x89, 0x18, 0x89, 0x48, 0x04, 0x89, 0x50, 0x08, 0x89, 0x70, 0x0C, 0x89, 0x78, 0x10, 0x89, 0x68,
    0x14, 0x8F, 0x40, 0x18, 0x89, 0x60, 0x1C, 0xFF, 0x70, 0x18, 0x29, 0xC0, 0xC3, 0x8D, 0x76, 0x00,
    0x8B, 0x60, 0x1C, 0xFF, 0x70, 0x18, 0x09, 0xD2, 0x75, 0x01, 0x42, 0x52, 0x8B, 0x18, 0x8B, 0x48,
    0x04, 0x8B, 0x70, 0x0C, 0x8B, 0x78, 0x10, 0x8B, 0x68, 0x14, 0x8B, 0x50, 0x08, 0x58, 0xC3, 0x90,
};

test "setjmp: lifted throws, nested buffers and tail jumps agree with the native CPU" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the setjmp link run did not run\n", .{});
        return error.SkipZigTest;
    };
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const inc = try std.fmt.allocPrint(a, "-I{s}", .{std.mem.span(dir_ptr)});

    const image = try corpus.buildCodeFixture(a, &code);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try corpus.runAllConfigured(gpa, io, &tmp, image, config_text, "out"));
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", a, .unlimited);
    try testing.expectEqualStrings("", fallback);

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    const host_bin = try corpus.joinPath(a, dir_path, "whole_host");
    const cc = [_][]const u8{
        "zig",                                                      "cc",
        "-std=gnu11",                                               "-O2",
        "-Wno-override-module",                                     inc,
        "test/lift/whole_host.c",                                   try corpus.joinPath(a, dir_path, "out/pe_recomp_rt.c"),
        try corpus.joinPath(a, dir_path, "out/pe_recomp_setjmp.c"), try corpus.joinPath(a, dir_path, "out/recomp_dispatch.c"),
        try corpus.joinPath(a, dir_path, "out/units/unit_0000.ll"), "-o",
        host_bin,
    };
    try corpus.runChecked(gpa, io, &cc);

    const image_path = try corpus.joinPath(a, dir_path, "in/game.exe");
    const oracle_bin = try corpus.buildOracle(gpa, io, dir_path);
    defer gpa.free(oracle_bin);
    const vectors = try corpus.vectorText(a, 0x00401000, corpus.mask_arith, null);
    var native = try corpus.runTool(gpa, io, tmp.dir, oracle_bin, image_path, vectors, "native");
    defer native.deinit(gpa);
    var lifted = try corpus.runTool(gpa, io, tmp.dir, host_bin, image_path, vectors, "whole");
    defer lifted.deinit(gpa);
    try corpus.requireAgree("setjmp fixture", lifted, native);
    // 0x107 from the nested throw, then three times 1; four arrivals at the landing pad.
    const want = std.fmt.comptimePrint("{d} ", .{((0x107 + 3) << 8) + 4});
    try testing.expect(std.mem.startsWith(u8, lifted.out, want));
    std.debug.print("setjmp: the fixture agrees with the native oracle on {d} vectors\n", .{corpus.vectors_per_case});
}

test "setjmp: a routine that is not a function start, or is also a fallback, fails the lift" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try corpus.buildCodeFixture(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bad = "[setjmp]\nsetjmp = 0x401001\nlongjmp = 0x401100\nconvention = \"watcom\"\n";
    try testing.expectEqual(@as(u8, 1), try corpus.runAllConfigured(gpa, io, &tmp, image, bad, "out"));
    const both = config_text ++ std.fmt.comptimePrint("[fallback]\nfunctions = [0x{X}]\n", .{setjmp_va});
    try testing.expectEqual(@as(u8, 1), try corpus.runAllConfigured(gpa, io, &tmp, image, both, "out"));
}

test "setjmp: the config table needs all three keys and a known convention" {
    const cases = [_]struct { text: []const u8, key: []const u8 }{
        .{ .text = "[setjmp]\nsetjmp = 1\nconvention = \"watcom\"\n", .key = "setjmp.longjmp" },
        .{ .text = "[setjmp]\nsetjmp = 1\nlongjmp = 2\n", .key = "setjmp.convention" },
        .{ .text = "[setjmp]\nsetjmp = 1\nlongjmp = 2\nconvention = \"msvc\"\n", .key = "setjmp.convention" },
        .{ .text = "[setjmp]\nsetjmp = 1\nlongjmp = 1\nconvention = \"watcom\"\n", .key = "setjmp.longjmp" },
        .{ .text = "[setjmp]\nsj = 1\n", .key = "setjmp.sj" },
    };
    for (cases) |c| {
        var diag: config.ConfigError = .{};
        try testing.expectError(error.ConfigInvalid, config.parse(testing.allocator, "g.toml", c.text, &diag));
        try testing.expectEqualStrings(c.key, diag.key.?);
    }
}
