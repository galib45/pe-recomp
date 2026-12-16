const std = @import("std");
const testing = std.testing;
const probe = @import("probe.zig");

const code_va: u32 = 0x1000;

/// Probe the first byte of `code`, which is one code section of `code.len` bytes at 0x1000.
fn probeStart(code: []const u8) probe.ProbeResult {
    return probe.probeFunctionBody(code, code_va, code_va + @as(u32, @intCast(code.len)), code_va, probe.MAX_PROBE_WINDOW);
}

test "probe accepts a prologue that reaches ret" {
    const code = [_]u8{ 0x55, 0x89, 0xe5, 0x5d, 0xc3 };
    const r = probeStart(&code);
    try testing.expect(r.accepted);
    try testing.expectEqual(code_va + 5, r.terminator_va);
}

test "probe accepts a function whose first instruction is a tail jmp" {
    const code = [_]u8{ 0xe9, 0x05, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3 };
    try testing.expect(probeStart(&code).accepted);
}

test "probe accepts retn" {
    const code = [_]u8{ 0xc2, 0x00, 0x00 };
    try testing.expect(probeStart(&code).accepted);
}

test "probe accepts register pushes before a short NUL run" {
    // push ebx; push esi; push edi; ret. Reads as "SVW" then \xc3, so no ASCII reject.
    const code = [_]u8{ 0x53, 0x56, 0x57, 0xc3 };
    try testing.expect(probeStart(&code).accepted);
}

test "probe rejects a vtable of three aligned code pointers" {
    var code: [0x20]u8 = undefined;
    @memset(&code, 0x90);
    std.mem.writeInt(u32, code[0..4], code_va + 0x10, .little);
    std.mem.writeInt(u32, code[4..8], code_va + 0x14, .little);
    std.mem.writeInt(u32, code[8..12], code_va + 0x18, .little);
    const r = probeStart(&code);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("vtable (3 aligned code pointers)", r.reject_reason);
}

test "probe rejects zero fill" {
    const code: [16]u8 = @splat(0); // zero fill
    const r = probeStart(&code);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("zero-fill (4+ add [eax], al)", r.reject_reason);
}

test "probe rejects an ASCII string literal" {
    const code = [_]u8{ 't', 'e', 's', 't', 0, 0xc3 };
    const r = probeStart(&code);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("ASCII string literal", r.reject_reason);
}

test "probe rejects a UTF-16 string literal" {
    const code = [_]u8{ 't', 0, 'e', 0, 's', 0, 't', 0, 0, 0, 0xc3 };
    const r = probeStart(&code);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("UTF-16 string literal", r.reject_reason);
}

test "probe rejects int3, hlt and ud2" {
    const traps = [_][]const u8{ &.{0xcc}, &.{0xf4}, &.{ 0x0f, 0x0b } };
    for (traps) |t| {
        const r = probeStart(t);
        try testing.expect(!r.accepted);
        try testing.expectEqualStrings("NOT_COMPILED instruction", r.reject_reason);
    }
}

test "probe rejects an undecodable byte" {
    const code = [_]u8{ 0xff, 0xff, 0xc3 };
    const r = probeStart(&code);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("undecodable byte", r.reject_reason);
}

test "probe accepts a long function that reaches the section end" {
    var code: [0x50]u8 = undefined;
    @memset(&code, 0x90);
    code[0x40] = 0xc3;
    // The section is 0x50 bytes; the window is the whole section and the ret is inside it.
    try testing.expect(probeStart(&code).accepted);
}

test "probe rejects a window with no terminator that stops short of the section end" {
    var code: [0x2000]u8 = undefined;
    @memset(&code, 0x90);
    const r = probeStart(&code);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("no terminator in window", r.reject_reason);
}

test "probe rejects a candidate outside the code section" {
    const code = [_]u8{0xc3};
    const r = probe.probeFunctionBody(&code, code_va, code_va + 1, code_va + 1, probe.MAX_PROBE_WINDOW);
    try testing.expect(!r.accepted);
    try testing.expectEqualStrings("candidate outside code section", r.reject_reason);
}
