const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
const lift = @import("../lift.zig");
const ir = @import("ir.zig");

/// One synthetic instruction case. The bytes are our own test code, so they may be
/// committed; no game bytes are in this file.
pub const Case = struct {
    name: []const u8,
    /// At most 16 bytes, ending in `ret`. Each case starts at its own 16-byte-aligned VA.
    bytes: []const u8,
    /// EFLAGS bits compared after the call (the defined flags of this instruction).
    flag_mask: u32,
};

/// Defined-flag masks, EFLAGS bits (CF 0, PF 2, AF 4, ZF 6, SF 7, OF 11). The mask lives in the
/// corpus entry, not in the lifter, so the oracle decides what is compared.
/// Arithmetic (add, sub, adc, sbb, cmp, neg, inc, dec) and every form that writes no flag
/// (mov, lea, movzx, xchg, push, pop, not, setcc, nop) compare all six. A form that writes no
/// flag passes the input flags through, so the mask also checks the pass-through.
pub const mask_arith: u32 = 0x8D5;
/// Logic (and, or, xor, test): AF is undefined on hardware, so it is left out.
pub const mask_logic: u32 = 0x8C5;

pub const cases = [_]Case{
    .{ .name = "mov_eax_imm32", .bytes = &.{ 0xB8, 0x78, 0x56, 0x34, 0x12, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "add_eax_ecx", .bytes = &.{ 0x01, 0xC8, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "sub_al_7f", .bytes = &.{ 0x2C, 0x7F, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "sub_eax_ecx", .bytes = &.{ 0x29, 0xC8, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "adc_edx_ebx", .bytes = &.{ 0x11, 0xDA, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "adc_eax_imm8", .bytes = &.{ 0x83, 0xD0, 0x05, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "sbb_ah_cl", .bytes = &.{ 0x18, 0xCC, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "cmp_esi_edi", .bytes = &.{ 0x39, 0xFE, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "cmp_al_80", .bytes = &.{ 0x3C, 0x80, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "neg_eax", .bytes = &.{ 0xF7, 0xD8, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "neg_al", .bytes = &.{ 0xF6, 0xD8, 0xC3 }, .flag_mask = mask_arith },
    // inc and dec leave CF unchanged. That is defined behaviour, so CF stays in the mask and
    // the corpus checks that it is preserved.
    .{ .name = "inc_ecx", .bytes = &.{ 0x41, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "inc_eax", .bytes = &.{ 0x40, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "dec_eax", .bytes = &.{ 0x48, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "and_eax_f0f0f0f0", .bytes = &.{ 0x25, 0xF0, 0xF0, 0xF0, 0xF0, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "and_cl_dl", .bytes = &.{ 0x20, 0xD1, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "or_ebx_80000000", .bytes = &.{ 0x81, 0xCB, 0x00, 0x00, 0x00, 0x80, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "or_al_ah", .bytes = &.{ 0x08, 0xE0, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "xor_edi_edi", .bytes = &.{ 0x31, 0xFF, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "test_al_80", .bytes = &.{ 0xA8, 0x80, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "test_ecx_edx", .bytes = &.{ 0x85, 0xD1, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "not_ecx", .bytes = &.{ 0xF7, 0xD1, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "add_eax_neg1", .bytes = &.{ 0x83, 0xC0, 0xFF, 0xC3 }, .flag_mask = mask_arith },
    // Moves, including the high-byte registers and 16-bit writes that merge into the register.
    .{ .name = "mov_al_imm8", .bytes = &.{ 0xB0, 0x5A, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "mov_ah_imm8", .bytes = &.{ 0xB4, 0x7E, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "mov_bh_cl", .bytes = &.{ 0x88, 0xCF, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "mov_ch_dl", .bytes = &.{ 0x88, 0xD5, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "mov_ax_imm16", .bytes = &.{ 0x66, 0xB8, 0x34, 0x12, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "mov_cx_dx", .bytes = &.{ 0x66, 0x89, 0xD1, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "mov_edx_imm32", .bytes = &.{ 0xBA, 0xEF, 0xBE, 0xAD, 0xDE, 0xC3 }, .flag_mask = mask_arith },
    // Zero and sign extension from memory at the data section (data_va is the first byte at 0x402010).
    .{ .name = "movzx_eax_byte_mem", .bytes = &.{ 0x0F, 0xB6, 0x05, 0x10, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "movsx_ecx_byte_mem", .bytes = &.{ 0x0F, 0xBE, 0x0D, 0x10, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "movsx_eax_word_mem", .bytes = &.{ 0x0F, 0xBF, 0x05, 0x12, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "movzx_ecx_word_mem", .bytes = &.{ 0x0F, 0xB7, 0x0D, 0x10, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    // lea: base + index*4 - 16, no memory access and no flags.
    .{ .name = "lea_three_part", .bytes = &.{ 0x8D, 0x44, 0x91, 0xF0, 0xC3 }, .flag_mask = mask_arith },
    // xchg in the short eax form, the general register form, and with memory.
    .{ .name = "xchg_eax_ecx", .bytes = &.{ 0x91, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "xchg_ebx_edx", .bytes = &.{ 0x87, 0xDA, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "xchg_mem_edx", .bytes = &.{ 0x87, 0x15, 0x10, 0x20, 0x40, 0x00, 0x8B, 0x0D, 0x10, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    // Stack: register, sign-extended immediates, a memory source, and a round trip through memory.
    .{ .name = "push_pop_reg", .bytes = &.{ 0x51, 0x58, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "push_imm8_ff", .bytes = &.{ 0x6A, 0xFF, 0x5A, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "push_imm32", .bytes = &.{ 0x68, 0x78, 0x56, 0x34, 0x12, 0x5B, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "push_mem_pop_esi", .bytes = &.{ 0xFF, 0x35, 0x10, 0x20, 0x40, 0x00, 0x5E, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "pop_mem_roundtrip", .bytes = &.{ 0x51, 0x8F, 0x05, 0x10, 0x20, 0x40, 0x00, 0x8B, 0x05, 0x10, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    // setcc for an equal, an above and a less-than condition (each result is 0 or 1).
    .{ .name = "sete_al", .bytes = &.{ 0x0F, 0x94, 0xC0, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "seta_cl", .bytes = &.{ 0x0F, 0x97, 0xC1, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "setl_dl", .bytes = &.{ 0x0F, 0x9C, 0xC2, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "nop_ret", .bytes = &.{ 0x90, 0xC3 }, .flag_mask = mask_arith },
    // Control flow (plan 04-04). Each case's index in `cases` is the number the jump displacements
    // below name; `control_first` is the index of the first control case (checked after the table).
    .{ .name = "diamond_cmp_jg", .bytes = &diamond_bytes, .flag_mask = mask_arith },
    .{ .name = "loop_sum_jz_jnz", .bytes = &loop_sum_bytes, .flag_mask = mask_logic },
    .{ .name = "loop_insn_jecxz", .bytes = &loop_insn_bytes, .flag_mask = mask_logic },
    .{ .name = "jecxz_skip_inc", .bytes = &jecxz_skip_bytes, .flag_mask = mask_logic },
    .{ .name = "ret_imm16_8", .bytes = &.{ 0xC2, 0x08, 0x00 }, .flag_mask = mask_arith },
    .{ .name = "tail_jmp_add11", .bytes = &tail_jmp_bytes, .flag_mask = mask_arith },
    .{ .name = "fall_tail_inc16", .bytes = &fall_tail_bytes, .flag_mask = mask_arith },
    .{ .name = "add_11_ret", .bytes = &.{ 0x83, 0xC0, 0x11, 0xC3 }, .flag_mask = mask_arith },
} ++ cond_cases;

/// Index of the first control-flow case in `cases`.
const control_first: usize = 47;

comptime {
    std.debug.assert(cases.len == control_first + 8 + 18);
}

/// Conditional branches (plan 04-04): one case per jcc condition code (the sixteen names in x86
/// order), then loope and loopne. Each compares eax with ecx (or sets the flags with `inc`), skips
/// or runs one `inc eax` on the branch, and returns. The loop forms OR the counter with 1 first, so
/// the count is 1..7 and never 2^32.
const cond_names = [16][]const u8{ "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja", "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg" };
const cond_bytes: [16][6]u8 = blk: {
    var b: [16][6]u8 = undefined;
    for (0..16) |cc| b[cc] = .{ 0x39, 0xC8, @as(u8, 0x70) + @as(u8, @intCast(cc)), 0x01, 0x40, 0xC3 };
    break :blk b;
};
const loope_bytes = [_]u8{ 0x83, 0xE1, 0x07, 0x83, 0xC9, 0x01, 0x40, 0xE1, 0xFD, 0xC3 };
const loopne_bytes = [_]u8{ 0x83, 0xE1, 0x07, 0x83, 0xC9, 0x01, 0x40, 0xE0, 0xFD, 0xC3 };
const cond_cases = blk: {
    var out: [18]Case = undefined;
    for (0..16) |cc| out[cc] = .{ .name = cond_names[cc], .bytes = &cond_bytes[cc], .flag_mask = mask_arith };
    out[16] = .{ .name = "loope_body", .bytes = &loope_bytes, .flag_mask = mask_arith };
    out[17] = .{ .name = "loopne_body", .bytes = &loopne_bytes, .flag_mask = mask_arith };
    break :blk out;
};

/// Image VA of the case at index `k`: the same placement as `caseVa`, usable at comptime.
fn caseVaAt(comptime k: usize) u32 {
    return image_base + text_rva + case_stride * @as(u32, k);
}

/// `E9 rel32` from the case at index `from` to the case at index `to` (a near jump with the
/// displacement measured from the end of the five-byte instruction).
fn jmpRel32(comptime from: usize, comptime to: usize) [5]u8 {
    const rel: u32 = caseVaAt(to) -% (caseVaAt(from) + 5);
    return .{ 0xE9, @truncate(rel), @truncate(rel >> 8), @truncate(rel >> 16), @truncate(rel >> 24) };
}

// Diamond: cmp eax, ecx; jg taken; mov dl, 1; jmp join; taken: mov dl, 2; join: ret.
const diamond_bytes = [_]u8{ 0x39, 0xC8, 0x7F, 0x04, 0xB2, 0x01, 0xEB, 0x02, 0xB2, 0x02, 0xC3 };
// Bounded loop: the counter is masked to 0..63 first, and a test guards the first iteration.
// and ecx, 0x3f; xor eax, eax; test ecx, ecx; jz done; body: add eax, ecx; dec ecx; jnz body; done: ret.
// Mask logic: the jz path ends with test (AF undefined), so AF is left out of the compare.
const loop_sum_bytes = [_]u8{ 0x83, 0xE1, 0x3F, 0x31, 0xC0, 0x85, 0xC9, 0x74, 0x05, 0x01, 0xC8, 0x49, 0x75, 0xFB, 0xC3 };
// loop form: and ecx, 0x1f; xor eax, eax; jecxz done; body: inc eax; loop body; done: ret.
const loop_insn_bytes = [_]u8{ 0x83, 0xE1, 0x1F, 0x31, 0xC0, 0xE3, 0x03, 0x40, 0xE2, 0xFD, 0xC3 };
// jecxz skip: and ecx, 0x1f; jecxz over the inc; inc eax; ret.
const jecxz_skip_bytes = [_]u8{ 0x83, 0xE1, 0x1F, 0xE3, 0x01, 0x40, 0xC3 };
// Tail jump to the add_11_ret case (index control_first + 7); the jump is the whole function.
const tail_jmp_bytes = jmpRel32(control_first + 5, control_first + 7);
// Fall-through tail: sixteen inc eax fill the slot, so the last one falls into the next case.
const fall_tail_bytes: [16]u8 = @splat(0x40);

/// Writable `.data` section that the memory cases read and write: RVA 0x2000, so its linked VA
/// is 0x00402000. The case bytes above name addresses 0x00402010 and 0x00402012 directly.
pub const data_va: u32 = 0x00402000;
const data_rva: u32 = 0x2000;
const data_size: u32 = 0x200;

/// Linked image base of the fixture. The recomp32 profile uses the linked base (OD-1).
pub const image_base: u32 = 0x00400000;
const text_rva: u32 = 0x1000;
const case_stride: u32 = 16;

/// 8 edge vectors followed by 256 seeded random vectors, per case.
pub const vectors_per_case: usize = 264;
const edge_count: usize = 8;
const edge_values = [_]u32{ 0, 1, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff };
const vector_seed: u64 = 0x5EED0401;

/// Entry VA of case `index`: `.text` at RVA 0x1000 plus a 16-byte stride.
pub fn caseVa(index: usize) u32 {
    return image_base + text_rva + @as(u32, @intCast(index)) * case_stride;
}

/// PE32 fixture holding every case: `.text` at RVA 0x1000, file offset 0x400, then a writable
/// `.data` section at RVA 0x2000 (`data_va`). The data bytes are our own deterministic pattern.
pub fn buildFixture(gpa: std.mem.Allocator) ![]u8 {
    comptime std.debug.assert(data_va == image_base + data_rva);
    const text_size: u32 = std.mem.alignForward(u32, case_stride * @as(u32, @intCast(cases.len)), 0x200);
    const data_off: usize = 0x400 + @as(usize, text_size);
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{
                .name = ".text",
                .virtual_size = text_size,
                .virtual_address = text_rva,
                .size_of_raw_data = text_size,
                .pointer_to_raw_data = 0x400,
                .characteristics = 0x60000020,
            },
            .{
                .name = ".data",
                .virtual_size = data_size,
                .virtual_address = data_rva,
                .size_of_raw_data = data_size,
                .pointer_to_raw_data = @intCast(data_off),
                .characteristics = 0xC0000040,
            },
        },
        .file_len = data_off + @as(usize, data_size),
        .image_base = image_base,
        .entry_rva = text_rva,
    });
    for (cases, 0..) |c, i| {
        std.debug.assert(c.bytes.len <= case_stride);
        const at = 0x400 + i * case_stride;
        @memcpy(bytes[at .. at + c.bytes.len], c.bytes);
    }
    for (bytes[data_off..][0..@as(usize, data_size)], 0..) |*b, i| b.* = @truncate(i *% 0x9D +% 0x21);
    return bytes;
}

/// Vector lines for one case: `<hexVA> <mask> <eflags_in> <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp>`.
/// Vectors 0..7 set eax to each edge value and the rest to 0 with eflags 0x202. Vectors 8..263
/// take seven random registers and eflags = (random & 0x8D5) | 0x202, from one fixed seed.
pub fn writeVectors(w: *std.Io.Writer, va: u32, flag_mask: u32) !void {
    var prng = std.Random.DefaultPrng.init(vector_seed);
    const rnd = prng.random();
    var i: usize = 0;
    while (i < vectors_per_case) : (i += 1) {
        var regs: [7]u32 = @splat(0); // eax ecx edx ebx esi edi ebp
        var ef: u32 = 0x202;
        if (i < edge_count) {
            regs[0] = edge_values[i];
        } else {
            for (&regs) |*r| r.* = rnd.int(u32);
            ef = (rnd.int(u32) & 0x8D5) | 0x202;
        }
        try w.print("{x} {x} {x} {x} {x} {x} {x} {x} {x} {x}\n", .{
            va, flag_mask, ef, regs[0], regs[1], regs[2], regs[3], regs[4], regs[5], regs[6],
        });
    }
}

/// `dispatch.c`: the function table the harness calls through, one `sub_<VA8>` per VA.
pub fn writeDispatch(w: *std.Io.Writer, vas: []const u32) !void {
    try w.writeAll(
        \\#include <stdint.h>
        \\typedef void (*recomp_func_t)(void);
        \\struct dispatch_entry { uint32_t va; recomp_func_t fn; };
        \\
    );
    for (vas) |va| try w.print("void sub_{X:0>8}(void);\n", .{va});
    try w.writeAll("const struct dispatch_entry recomp_dispatch_table[] = {\n");
    for (vas) |va| try w.print("  {{ 0x{X:0>8}u, sub_{X:0>8} }},\n", .{ va, va });
    try w.writeAll("};\n");
    try w.print("const unsigned recomp_dispatch_count = {d};\n", .{vas.len});
}

fn exitedOk(term: std.process.Child.Term) bool {
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

/// Run `zig cc` (or any command) with stdout and stderr captured, and fail on a non-zero exit.
fn runChecked(gpa: std.mem.Allocator, io: std.Io, argv: []const []const u8) !void {
    const res = try std.process.run(gpa, io, .{ .argv = argv });
    defer gpa.free(res.stdout);
    defer gpa.free(res.stderr);
    if (!exitedOk(res.term)) {
        std.debug.print("lift corpus: command failed: {s}\n{s}", .{ argv[0], res.stderr });
        return error.CommandFailed;
    }
}

/// Spawn `argv` with stdin from a file (or ignored), stdout and stderr to files in `dir`.
fn runWithFiles(
    io: std.Io,
    dir: std.Io.Dir,
    argv: []const []const u8,
    stdin_name: ?[]const u8,
    stdout_name: []const u8,
    stderr_name: []const u8,
) !std.process.Child.Term {
    const in_f: ?std.Io.File = if (stdin_name) |n| try dir.openFile(io, n, .{}) else null;
    defer if (in_f) |f| f.close(io);
    const out_f = try dir.createFile(io, stdout_name, .{});
    defer out_f.close(io);
    const err_f = try dir.createFile(io, stderr_name, .{});
    defer err_f.close(io);
    const stdin_io: std.process.SpawnOptions.StdIo = if (in_f) |f| .{ .file = f } else .ignore;
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = stdin_io,
        .stdout = .{ .file = out_f },
        .stderr = .{ .file = err_f },
    });
    return child.wait(io);
}

fn joinPath(gpa: std.mem.Allocator, dir_path: []const u8, name: []const u8) ![]u8 {
    return std.fs.path.join(gpa, &.{ dir_path, name });
}

// Lift, compile, run and compare the corpus. The native oracle is the reference: every
// result line of the lifted harness must equal the line the original bytes produce.
test "lift corpus: mov_eax_imm32 matches native oracle" {
    const gpa = testing.allocator;
    const io = testing.io;
    std.debug.print("lift corpus: zig {s}\n", .{builtin.zig_version_string});

    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    var vas: [cases.len]u32 = undefined;
    for (&vas, 0..) |*v, i| v.* = caseVa(i);

    // 1. Lift every case into one module through the library entry point. The fixture is
    //    emitted at its own base (delta 0), the same as `lift --base 0x00400000`, so the
    //    harness loads the original fixture bytes unchanged.
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, &.{}, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }

    // 2. Everything else goes into a temporary directory the test creates.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "image.exe", .data = image });
    try tmp.dir.writeFile(io, .{ .sub_path = "module.ll", .data = w.text() });

    var disp = std.Io.Writer.Allocating.init(gpa);
    defer disp.deinit();
    try writeDispatch(&disp.writer, &vas);
    try tmp.dir.writeFile(io, .{ .sub_path = "dispatch.c", .data = disp.written() });

    var vec = std.Io.Writer.Allocating.init(gpa);
    defer vec.deinit();
    for (cases, 0..) |c, i| try writeVectors(&vec.writer, caseVa(i), c.flag_mask);
    try tmp.dir.writeFile(io, .{ .sub_path = "vectors.txt", .data = vec.written() });

    // 3. Compile: lifted module with zig cc, harness, and the i386 oracle.
    const ll = try joinPath(gpa, dir_path, "module.ll");
    defer gpa.free(ll);
    const module_o = try joinPath(gpa, dir_path, "module.o");
    defer gpa.free(module_o);
    const dispatch_c = try joinPath(gpa, dir_path, "dispatch.c");
    defer gpa.free(dispatch_c);
    const harness_bin = try joinPath(gpa, dir_path, "harness");
    defer gpa.free(harness_bin);
    const oracle_bin = try joinPath(gpa, dir_path, "oracle32");
    defer gpa.free(oracle_bin);
    const image_path = try joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);

    const cc_module = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", ll, "-o", module_o };
    try runChecked(gpa, io, &cc_module);
    const cc_harness = [_][]const u8{
        "zig",          "cc", "-std=c11", "-D_GNU_SOURCE", "-O1",
        "test/lift/harness.c", dispatch_c, module_o, "-o", harness_bin,
    };
    try runChecked(gpa, io, &cc_harness);
    const cc_oracle = [_][]const u8{ "zig", "cc", "-target", "x86-linux-musl", "-static", "-O1", "test/lift/oracle32.c", "-o", oracle_bin };
    try runChecked(gpa, io, &cc_oracle);

    // 4. Selftest. If the oracle cannot be executed at all, the corpus is unavailable here.
    const selftest_argv = [_][]const u8{ oracle_bin, "--selftest" };
    const st_term = runWithFiles(io, tmp.dir, &selftest_argv, null, "selftest.out", "selftest.err") catch |e| {
        std.debug.print("lift corpus: oracle32 cannot be executed here ({s}); corpus skipped\n", .{@errorName(e)});
        return error.SkipZigTest;
    };
    if (!exitedOk(st_term)) {
        const st_err = try tmp.dir.readFileAlloc(io, "selftest.err", gpa, .unlimited);
        defer gpa.free(st_err);
        std.debug.print("lift corpus: oracle32 selftest failed:\n{s}", .{st_err});
        return error.SelftestFailed;
    }

    // 5. Run both on the same vectors and compare stdout byte for byte, line by line.
    const harness_argv = [_][]const u8{ harness_bin, image_path };
    const h_term = try runWithFiles(io, tmp.dir, &harness_argv, "vectors.txt", "harness.out", "harness.err");
    if (!exitedOk(h_term)) {
        const h_err = try tmp.dir.readFileAlloc(io, "harness.err", gpa, .unlimited);
        defer gpa.free(h_err);
        std.debug.print("lift corpus: harness failed:\n{s}", .{h_err});
        return error.HarnessFailed;
    }
    const oracle_argv = [_][]const u8{ oracle_bin, image_path };
    const o_term = try runWithFiles(io, tmp.dir, &oracle_argv, "vectors.txt", "oracle.out", "oracle.err");
    if (!exitedOk(o_term)) {
        const o_err = try tmp.dir.readFileAlloc(io, "oracle.err", gpa, .unlimited);
        defer gpa.free(o_err);
        std.debug.print("lift corpus: oracle failed:\n{s}", .{o_err});
        return error.OracleFailed;
    }

    const h_out = try tmp.dir.readFileAlloc(io, "harness.out", gpa, .unlimited);
    defer gpa.free(h_out);
    const o_out = try tmp.dir.readFileAlloc(io, "oracle.out", gpa, .unlimited);
    defer gpa.free(o_out);

    var hit = std.mem.splitScalar(u8, h_out, '\n');
    var oit = std.mem.splitScalar(u8, o_out, '\n');
    var index: usize = 0;
    while (true) {
        const a = hit.next();
        const b = oit.next();
        if (a == null and b == null) break;
        const la = a orelse "";
        const lb = b orelse "";
        if (la.len == 0 and lb.len == 0) continue; // trailing newline in both files
        if (!std.mem.eql(u8, la, lb)) {
            const case_index = index / vectors_per_case;
            std.debug.print(
                "lift corpus: MISMATCH case {s} vector {d}\n  harness: {s}\n  oracle:  {s}\n",
                .{ cases[case_index].name, index % vectors_per_case, la, lb },
            );
            return error.OutputMismatch;
        }
        const ci = index / vectors_per_case;
        if (isStackCase(cases[ci].name) and !espBalanced(la)) {
            std.debug.print("lift corpus: esp not balanced in case {s} vector {d}: {s}\n", .{ cases[ci].name, index % vectors_per_case, la });
            return error.StackUnbalanced;
        }
        // ret 8 pops its return address and 8 bytes more, so esp ends 8 bytes above where it started.
        if (std.mem.eql(u8, cases[ci].name, "ret_imm16_8") and espDelta(la) != 8) {
            std.debug.print("lift corpus: ret 8 esp_delta is not 8 in vector {d}: {s}\n", .{ index % vectors_per_case, la });
            return error.RetImmediateWrong;
        }
        index += 1;
    }
    const expected = vectors_per_case * cases.len;
    if (index != expected) {
        std.debug.print("lift corpus: expected {d} result lines, got {d}\n", .{ expected, index });
        return error.WrongLineCount;
    }
    std.debug.print("lift corpus: {d} cases, {d} vectors, harness and native oracle agree\n", .{ cases.len, index });
}

/// Cases that push and pop their own stack slot, so esp must end where it started.
fn isStackCase(name: []const u8) bool {
    return std.mem.indexOf(u8, name, "push") != null or std.mem.indexOf(u8, name, "pop") != null;
}

/// True when the result line's esp_delta (the eighth field) is 0.
fn espBalanced(line: []const u8) bool {
    return espDelta(line) == 0;
}

/// The result line's esp_delta (the eighth field), signed decimal; null when the line has no such field.
fn espDelta(line: []const u8) ?i64 {
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    var field: usize = 0;
    while (it.next()) |tok| : (field += 1) {
        if (field == 7) return std.fmt.parseInt(i64, tok, 10) catch null;
    }
    return null;
}

fn isIdentByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '.';
}

/// True when `word` occurs in `text` as a whole word, not inside a longer name.
fn hasWord(text: []const u8, word: []const u8) bool {
    var from: usize = 0;
    while (std.mem.indexOfPos(u8, text, from, word)) |at| {
        const end = at + word.len;
        const left_ok = at == 0 or !isIdentByte(text[at - 1]);
        const right_ok = end >= text.len or !isIdentByte(text[end]);
        if (left_ok and right_ok) return true;
        from = at + 1;
    }
    return false;
}

test "lifted corpus output has no poison-generating keyword, and every ret publishes the flags" {
    const gpa = testing.allocator;
    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);
    var vas: [cases.len]u32 = undefined;
    for (&vas, 0..) |*v, i| v.* = caseVa(i);

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, &.{}, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }
    const text = w.text();

    // SC4: the lifter never emits a keyword that makes guest arithmetic poison (Pitfall 1).
    for ([_][]const u8{ "nsw", "nuw", "exact", "inbounds", "nneg", "disjoint", "samesign" }) |bad| {
        if (hasWord(text, bad)) {
            std.debug.print("lift corpus: banned keyword '{s}' in the lifted output\n", .{bad});
            return error.PoisonKeyword;
        }
    }
    try testing.expect(std.mem.indexOf(u8, text, "target triple") == null);

    // Each function has at least one exit, and every `ret void` (an exit or a tail call) is
    // preceded by the flag publication. A function may have several exits or tails (plan 04-04).
    const rets = std.mem.count(u8, text, "  ret void\n");
    const publishes = std.mem.count(u8, text, "store i32 8, ptr @g_flag_k, align 4\n");
    try testing.expect(rets >= vas.len);
    try testing.expectEqual(rets, publishes);
}

test "dispatch.c declares each function and the table has one entry per VA" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    const vas = [_]u32{ 0x00401000, 0x00401010 };
    try writeDispatch(&out.writer, &vas);
    const t = out.written();
    try testing.expect(std.mem.indexOf(u8, t, "void sub_00401000(void);\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "{ 0x00401010u, sub_00401010 },\n") != null);
    try testing.expect(std.mem.indexOf(u8, t, "const unsigned recomp_dispatch_count = 2;\n") != null);
}

test "vector generator writes 264 lines of ten hex fields with the edge vectors first" {
    const gpa = testing.allocator;
    var out = std.Io.Writer.Allocating.init(gpa);
    defer out.deinit();
    try writeVectors(&out.writer, 0x00401000, 0);
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, out.written(), '\n');
    while (it.next()) |l| {
        if (l.len == 0) continue;
        lines += 1;
        try testing.expectEqual(@as(usize, 10), std.mem.count(u8, l, " ") + 1);
    }
    try testing.expectEqual(vectors_per_case, lines);
    try testing.expect(std.mem.startsWith(u8, out.written(), "401000 0 202 0 0 0 0 0 0 0\n"));
    try testing.expect(std.mem.indexOf(u8, out.written(), "401000 0 202 ffffffff 0 0 0 0 0 0\n") != null);
}
