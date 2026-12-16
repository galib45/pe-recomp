//! Seed probe (Phase 3, plan 03-07). A candidate VA that a relocated data word stores is
//! accepted as a function start only when its bytes decode as a function body: a run of
//! instructions that reaches a return or an unconditional jump, without hitting a
//! vtable, a string literal, zero fill, an undecodable byte or a trap. Game-agnostic: it
//! reads only the code bytes and the decoder. Port of pcrecomp's probes_as_function_body.

const std = @import("std");
const decode = @import("../x86/decode.zig");

/// Decode window in bytes (plan 03-07).
pub const MAX_PROBE_WINDOW: u32 = 4096;

pub const ProbeResult = struct {
    accepted: bool,
    /// VA just past the terminator instruction (accepted candidates only).
    terminator_va: u32 = 0,
    /// Why the candidate was rejected (rejected candidates only).
    reject_reason: []const u8 = "",
};

fn reject(reason: []const u8) ProbeResult {
    return .{ .accepted = false, .reject_reason = reason };
}

fn printable(b: u8) bool {
    return b >= 0x20 and b < 0x7F;
}

fn isPushPush(data: []const u8) bool {
    return data.len >= 2 and data[0] >= 0x50 and data[0] <= 0x57 and data[1] >= 0x50 and data[1] <= 0x57;
}

fn isNotCompiled(mnemonic: []const u8) bool {
    return std.mem.eql(u8, mnemonic, "int3") or std.mem.eql(u8, mnemonic, "hlt") or
        std.mem.eql(u8, mnemonic, "ud2");
}

/// Probe `candidate_va` inside the code `code` (which starts at `code_va`, ends at `code_end_va`).
pub fn probeFunctionBody(
    code: []const u8,
    code_va: u32,
    code_end_va: u32,
    candidate_va: u32,
    max_window: u32,
) ProbeResult {
    if (candidate_va < code_va or candidate_va >= code_end_va) return reject("candidate outside code section");
    const off: usize = candidate_va - code_va;
    const window: usize = @min(@as(usize, max_window), code.len - off);
    const data = code[off .. off + window];

    // Three aligned code pointers in a row: a vtable, not code.
    if (candidate_va % 4 == 0 and data.len >= 12) {
        var all = true;
        for (0..3) |k| {
            const p = std.mem.readInt(u32, data[4 * k ..][0..4], .little);
            if (p < code_va or p >= code_end_va) all = false;
        }
        if (all) return reject("vtable (3 aligned code pointers)");
    }

    // A NUL-terminated ASCII string, unless it opens with two register pushes (`push ebx;
    // push esi; push edi; push 0` reads as "SVWj\0").
    var n: usize = 0;
    while (n < data.len and printable(data[n])) n += 1;
    if (n >= 4 and n < data.len and data[n] == 0 and !isPushPush(data))
        return reject("ASCII string literal");

    // A NUL-terminated UTF-16 string.
    n = 0;
    while (2 * n + 1 < data.len and printable(data[2 * n]) and data[2 * n + 1] == 0) n += 1;
    if (n >= 4 and 2 * n + 1 < data.len and data[2 * n] == 0 and data[2 * n + 1] == 0)
        return reject("UTF-16 string literal");

    // Decode forward until a terminator, a rejection, or the end of the window.
    const end_va: u64 = @as(u64, candidate_va) + window;
    var cur: u32 = candidate_va;
    var zeros: u32 = 0;
    while (@as(u64, cur) < end_va) {
        const o: usize = cur - code_va;
        const r = decode.decodeOne(code[o..], cur);
        if (!r.ok) return reject("undecodable byte");
        const insn = &r.insn;
        const len: u32 = insn.length;
        if (len == 0) return reject("undecodable byte");

        const cat = decode.categoryName(insn);
        if (std.mem.eql(u8, cat, "RET") or std.mem.eql(u8, cat, "UNCOND_BR"))
            return .{ .accepted = true, .terminator_va = cur +% len };
        if (isNotCompiled(decode.mnemonic(insn))) return reject("NOT_COMPILED instruction");

        // Zero fill decodes as `add [eax], al` for as long as it lasts: four in a row is data.
        if (len == 2 and code[o] == 0 and code[o + 1] == 0) {
            zeros += 1;
            if (zeros >= 4) return reject("zero-fill (4+ add [eax], al)");
        } else {
            zeros = 0;
        }
        cur +%= len;
    }

    // No terminator in the window. Only a window that reaches the section end may stop
    // without one: real code does not end by falling out of .text.
    if (@as(u64, candidate_va) + window < code_end_va) return reject("no terminator in window");
    return .{ .accepted = true, .terminator_va = cur };
}
