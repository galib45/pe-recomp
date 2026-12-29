const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const pe32 = @import("../pe/pe32.zig");
const relocs = @import("../pe/relocs.zig");
const rebase = @import("../pe/rebase.zig");
const lift = @import("../lift.zig");
const ir = @import("ir.zig");
const inputs = @import("../analyze/inputs.zig");
const discover = @import("../analyze/discover.zig");
const decode = @import("../x86/decode.zig");

/// One synthetic instruction case. The bytes are our own test code, so they may be
/// committed; no game bytes are in this file.
pub const Case = struct {
    name: []const u8,
    /// At most 16 bytes, ending in `ret`. Each case starts at its own 16-byte-aligned VA.
    bytes: []const u8,
    /// EFLAGS bits compared after the call (the defined flags of this instruction).
    flag_mask: u32,
    /// Rewrites one vector's registers (eax ecx edx ebx esi edi ebp) before the vector is written,
    /// so an instruction that faults on some inputs (a zero divisor, a quotient that does not fit)
    /// only sees inputs it can run. Null for every case that needs no constraint.
    constrain: ?*const fn (*[7]u32) void = null,
};

/// Defined-flag masks, EFLAGS bits (CF 0, PF 2, AF 4, ZF 6, SF 7, OF 11). The mask lives in the
/// corpus entry, not in the lifter, so the oracle decides what is compared.
/// Arithmetic (add, sub, adc, sbb, cmp, neg, inc, dec) and every form that writes no flag
/// (mov, lea, movzx, xchg, push, pop, not, setcc, nop) compare all six. A form that writes no
/// flag passes the input flags through, so the mask also checks the pass-through.
pub const mask_arith: u32 = 0x8D5;
/// Logic (and, or, xor, test): AF is undefined on hardware, so it is left out.
pub const mask_logic: u32 = 0x8C5;

const base_cases = [_]Case{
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
} ++ cond_cases ++ call_cases;

/// Index of the first control-flow case in `cases`.
const control_first: usize = 47;

comptime {
    std.debug.assert(base_cases.len == control_first + 8 + 18 + 7);
}

/// Shifts and rotates (plan 04-06 task 1). A count of two or more defines CF PF ZF SF for shl, shr
/// and sar (mask 0x0C5, AF and OF undefined); rotates and rcl and rcr define CF and OF, and the
/// other flags pass through (mask 0x0D5). A count of one adds OF (0x8C5 and 0x8D5). The count-zero
/// case changes nothing, so it keeps every flag (0x8D5). Counts of two or more come from `or ecx, 2`,
/// which keeps the low five bits at two or more on every vector.
pub const mask_shift_multi: u32 = 0x0C5;
pub const mask_rot_multi: u32 = 0x0D5;
pub const mask_shift_one: u32 = 0x8C5;

const shift_cases = [_]Case{
    .{ .name = "shl_eax_3", .bytes = &.{ 0xC1, 0xE0, 0x03, 0xC3 }, .flag_mask = mask_shift_multi },
    .{ .name = "shl_al_1", .bytes = &.{ 0xD0, 0xE0, 0xC3 }, .flag_mask = mask_shift_one },
    .{ .name = "shr_edx_4", .bytes = &.{ 0xC1, 0xEA, 0x04, 0xC3 }, .flag_mask = mask_shift_multi },
    .{ .name = "shr_ecx_cl_or2", .bytes = &.{ 0x83, 0xC9, 0x02, 0xD3, 0xE9, 0xC3 }, .flag_mask = mask_shift_multi },
    .{ .name = "sar_ebx_31", .bytes = &.{ 0xC1, 0xFB, 0x1F, 0xC3 }, .flag_mask = mask_shift_multi },
    .{ .name = "sar_dx_5", .bytes = &.{ 0x66, 0xC1, 0xFA, 0x05, 0xC3 }, .flag_mask = mask_shift_multi },
    // A count above the 8-bit width: the result is the sign fill and CF is the sign bit.
    .{ .name = "sar_al_9", .bytes = &.{ 0xC0, 0xF8, 0x09, 0xC3 }, .flag_mask = mask_shift_multi },
    .{ .name = "rol_eax_1", .bytes = &.{ 0xD1, 0xC0, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "ror_ecx_7", .bytes = &.{ 0xC1, 0xC9, 0x07, 0xC3 }, .flag_mask = mask_rot_multi },
    .{ .name = "rol_edx_cl_or2", .bytes = &.{ 0x83, 0xC9, 0x02, 0xD3, 0xC2, 0xC3 }, .flag_mask = mask_shift_multi },
    .{ .name = "rcl_bl_1", .bytes = &.{ 0xD0, 0xD3, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "rcr_edi_cl_or2", .bytes = &.{ 0x83, 0xC9, 0x02, 0xD3, 0xDF, 0xC3 }, .flag_mask = mask_shift_multi },
    // and ecx, 0 makes the count zero: the destination and every flag are unchanged.
    .{ .name = "shl_eax_cl_zero", .bytes = &.{ 0x83, 0xE1, 0x00, 0xD3, 0xE0, 0xC3 }, .flag_mask = mask_logic },
};

/// Multiply, divide and sign extension (plan 04-06 task 2). mul and imul define CF and OF only, so
/// they compare 0x801. div and idiv define no flag, so they compare none (mask 0); their value is
/// in the registers. The constraints keep every vector clear of the faults: the divisor is odd, so
/// it is never zero, and the dividend is shaped so the quotient fits 32 bits. The faulting inputs
/// run in `fault_cases`, separately.
pub const mask_muldiv: u32 = 0x801;
pub const mask_none: u32 = 0;

/// div ebx: the divisor (ebx) is made odd, and edx is reduced modulo it, so edx:eax / ebx < 2^32.
fn constrainDivEbx(regs: *[7]u32) void {
    const d = regs[3] | 1;
    regs[2] = regs[2] % d;
    regs[3] = d;
}

/// idiv ecx: edx is the sign of eax (a 32-bit dividend), and the divisor is odd and not -1, so the
/// quotient fits and INT_MIN / -1 cannot arise.
fn constrainIdivEcx(regs: *[7]u32) void {
    const d = regs[1] | 1;
    regs[1] = if (d == 0xFFFFFFFF) 3 else d;
    regs[2] = @bitCast(@as(i32, @bitCast(regs[0])) >> 31);
}

/// idiv edi after cdq (which sets edx itself): the divisor is odd and not -1.
fn constrainIdivEdi(regs: *[7]u32) void {
    const d = regs[5] | 1;
    regs[5] = if (d == 0xFFFFFFFF) 3 else d;
}

/// div bx: the divisor is odd, and dx is reduced modulo it. The upper halves stay random.
fn constrainDivBx(regs: *[7]u32) void {
    regs[3] |= 1;
    regs[2] = (regs[2] & 0xFFFF0000) | (regs[2] & 0xFFFF) % (regs[3] & 0xFFFF);
}

/// div cl: the divisor is odd, and ah is reduced modulo it.
fn constrainDivCl(regs: *[7]u32) void {
    regs[1] |= 1;
    regs[0] = (regs[0] & 0xFFFF00FF) | ((regs[0] >> 8 & 0xFF) % (regs[1] & 0xFF)) << 8;
}

/// idiv by cx or cl after a sign extension: odd and not -1.
fn constrainIdivCx(regs: *[7]u32) void {
    regs[1] |= 1;
    if (regs[1] & 0xFF == 0xFF) regs[1] ^= 0xF0;
}

const muldiv_cases = [_]Case{
    .{ .name = "div_bx", .bytes = &.{ 0x66, 0xF7, 0xF3, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainDivBx },
    .{ .name = "div_cl", .bytes = &.{ 0xF6, 0xF1, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainDivCl },
    .{ .name = "cwd_idiv_cx", .bytes = &.{ 0x66, 0x99, 0x66, 0xF7, 0xF9, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainIdivCx },
    .{ .name = "cbw_idiv_cl", .bytes = &.{ 0x66, 0x98, 0xF6, 0xF9, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainIdivCx },
    .{ .name = "mul_ecx", .bytes = &.{ 0xF7, 0xE1, 0xC3 }, .flag_mask = mask_muldiv },
    .{ .name = "mul_cl", .bytes = &.{ 0xF6, 0xE1, 0xC3 }, .flag_mask = mask_muldiv },
    .{ .name = "imul_ebx", .bytes = &.{ 0xF7, 0xEB, 0xC3 }, .flag_mask = mask_muldiv },
    .{ .name = "imul_edx_esi", .bytes = &.{ 0x0F, 0xAF, 0xD6, 0xC3 }, .flag_mask = mask_muldiv },
    .{ .name = "imul_edi_ecx_7", .bytes = &.{ 0x6B, 0xF9, 0x07, 0xC3 }, .flag_mask = mask_muldiv },
    .{ .name = "div_ebx", .bytes = &.{ 0xF7, 0xF3, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainDivEbx },
    .{ .name = "idiv_ecx", .bytes = &.{ 0xF7, 0xF9, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainIdivEcx },
    .{ .name = "cdq_idiv_edi", .bytes = &.{ 0x99, 0xF7, 0xFF, 0xC3 }, .flag_mask = mask_none, .constrain = &constrainIdivEdi },
    .{ .name = "cdq", .bytes = &.{ 0x99, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "cwde", .bytes = &.{ 0x98, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "cwd", .bytes = &.{ 0x66, 0x99, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "cbw", .bytes = &.{ 0x66, 0x98, 0xC3 }, .flag_mask = mask_arith },
};

/// The faulting inputs. Each faults on every vector, so they run apart from the value cases: the
/// lifted harness must end by SIGILL (the trap) and the native oracle by SIGFPE. The test checks
/// that both end abnormally; it does not require the same signal.
///   fault_div_zero:     xor ecx, ecx; div ecx (zero divisor)
///   fault_div_cl_fit, fault_idiv_cx_min: the 8- and 16-bit quotients that do not fit
///   fault_idiv_int_min: edx:eax = -2^31 and ecx = -1; the quotient 2^31 does not fit
const fault_cases = [_]Case{
    .{ .name = "fault_div_zero", .bytes = &.{ 0x31, 0xC9, 0xF7, 0xF1, 0xC3 }, .flag_mask = mask_none },
    .{ .name = "fault_idiv_int_min", .bytes = &.{ 0xB8, 0x00, 0x00, 0x00, 0x80, 0x99, 0x83, 0xC9, 0xFF, 0xF7, 0xF9, 0xC3 }, .flag_mask = mask_none },
    // 0x1000 / 1 does not fit al; -0x8000 / -1 does not fit ax.
    .{ .name = "fault_div_cl_fit", .bytes = &.{ 0xB8, 0x00, 0x10, 0x00, 0x00, 0xB9, 0x01, 0x00, 0x00, 0x00, 0xF6, 0xF1, 0xC3 }, .flag_mask = mask_none },
    .{ .name = "fault_idiv_cx_min", .bytes = &.{ 0xB8, 0x00, 0x80, 0x00, 0x00, 0x66, 0x99, 0x83, 0xC9, 0xFF, 0x66, 0xF7, 0xF9, 0xC3 }, .flag_mask = mask_none },
};

/// The fault cases take the slots after the extra slots (unresolved target, switch arms and table).
const fault_slot0: usize = extra_slot0 + 3;

/// Flag-register and stack-frame forms (plan 04-06 task 3). clc, stc and cmc define CF only. pushfd
/// pushes the flags with the fixed bits, and `and eax, 0x8DF` keeps the modelled bits: 0x8DF is
/// 0x8D5 plus bits 1 and 3, which the CPU holds at one and zero, so IF and DF are dropped. The DF
/// case keeps DF (0xCDF). Every case whose name has push or pop is also checked for a balanced esp.
pub const mask_cf: u32 = 0x001;

const flag_cases = [_]Case{
    // 16-bit stack forms: two words make the dword that the 32-bit pop reads.
    .{ .name = "push16_reg_pop", .bytes = &.{ 0x66, 0x50, 0x66, 0x51, 0x5A, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "push16_imm_pop16", .bytes = &.{ 0x66, 0x6A, 0x80, 0x66, 0x68, 0x34, 0x12, 0x66, 0x58, 0x66, 0x5B, 0xC3 }, .flag_mask = mask_arith },
    // push word [0x00402012]; push esi; pop cx; pop dx; pop bx; ret.
    .{ .name = "push16_mem_pop16", .bytes = &.{ 0x66, 0xFF, 0x35, 0x12, 0x20, 0x40, 0x00, 0x56, 0x66, 0x59, 0x66, 0x5A, 0x66, 0x5B, 0xC3 }, .flag_mask = mask_arith },
    // push es as a word; push ax; pop edx: the selector is the high half of edx.
    .{ .name = "push16_sreg_pop", .bytes = &.{ 0x66, 0x06, 0x66, 0x50, 0x5A, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "stc_ret", .bytes = &.{ 0xF9, 0xC3 }, .flag_mask = mask_cf },
    .{ .name = "clc_ret", .bytes = &.{ 0xF8, 0xC3 }, .flag_mask = mask_cf },
    .{ .name = "cmc_ret", .bytes = &.{ 0xF5, 0xC3 }, .flag_mask = mask_cf },
    .{ .name = "sahf_only", .bytes = &.{ 0x9E, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "lahf_only", .bytes = &.{ 0x9F, 0xC3 }, .flag_mask = mask_arith },
    // sahf reads AH, lahf writes it back; and eax, 0xFF00 keeps AH for the register compare.
    .{ .name = "sahf_lahf", .bytes = &.{ 0x9E, 0x9F, 0x25, 0x00, 0xFF, 0x00, 0x00, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "pushfd_pop_eax", .bytes = &.{ 0x9C, 0x58, 0x25, 0xDF, 0x08, 0x00, 0x00, 0xC3 }, .flag_mask = mask_logic },
    // push 0x8D7; popfd sets the flags from it; pushfd and pop eax read them back.
    .{ .name = "popfd_pushfd", .bytes = &.{ 0x68, 0xD7, 0x08, 0x00, 0x00, 0x9D, 0x9C, 0x58, 0x25, 0xDF, 0x08, 0x00, 0x00, 0xC3 }, .flag_mask = mask_logic },
    .{ .name = "std_cld", .bytes = &.{ 0xFD, 0xFC, 0xC3 }, .flag_mask = mask_arith },
    // std, then pushfd sees DF set (bit 10 of the pushed word); cld restores DF before the return.
    .{ .name = "std_pushfd_df", .bytes = &.{ 0xFD, 0x9C, 0x58, 0x25, 0xDF, 0x0C, 0x00, 0x00, 0xFC, 0xC3 }, .flag_mask = mask_logic },
    // pushad, then the registers change, then popad restores them (the esp slot is skipped).
    .{ .name = "pushad_popad", .bytes = &.{ 0x60, 0xB8, 0x11, 0x11, 0x11, 0x11, 0xBB, 0x22, 0x22, 0x22, 0x22, 0x61, 0xC3 }, .flag_mask = mask_arith },
    // push ebp; mov ebp, esp; lea esp, [esp-8]; mov [ebp-4], eax; leave; ret. The frame is reserved
    // with lea, not sub: sub sets the flags from the stack address, and the harness stack and the
    // native stack are at different addresses, so their flags would differ for a reason that is not
    // the lifter. lea moves esp the same way and leaves every flag as it came in.
    .{ .name = "leave_frame", .bytes = &.{ 0x55, 0x89, 0xE5, 0x8D, 0x64, 0x24, 0xF8, 0x89, 0x45, 0xFC, 0xC9, 0xC3 }, .flag_mask = mask_arith },
};

/// String instructions (plan 04-07 task 2). The constraint hook sets the pointers and the count, so
/// every element stays in `.data` (RVA 0x2000, 512 bytes, at 0x00402000): a source at 0x402000 to
/// 0x40207F and a destination at 0x402080 to 0x4020FF, with a 31-element run of at most 124 bytes.
/// That keeps clear of the call cell at 0x4021F0. Counts are bounded by the hook, not by an
/// instruction in the bytes, so the flags of a compare are only what the string instruction wrote.
/// The memory state persists across vectors in both the harness and the oracle, in the same order,
/// so writes into `.data` are compared the same way on both sides.
fn constrainCopy(regs: *[7]u32) void {
    regs[1] &= 0x1F;
    regs[4] = data_va + (regs[4] & 0x7F);
    regs[5] = data_va + 0x80 + (regs[5] & 0x7F);
}

/// The destination is one dword above the source, so each element reads what the one before wrote.
fn constrainOverlap(regs: *[7]u32) void {
    regs[1] &= 0x1F;
    regs[4] = data_va + (regs[4] & 0x3F);
    regs[5] = regs[4] + 4;
}

fn constrainStore(regs: *[7]u32) void {
    regs[1] &= 0x1F;
    regs[5] = data_va + 0x80 + (regs[5] & 0x7F);
}

/// The scan starts in the first half of `.data`. Half the vectors search for a byte that is in the
/// buffer (the pattern is `offset * 0x9D + 0x21`, from the fixture), so the found exit runs too.
fn constrainScan(regs: *[7]u32) void {
    regs[1] &= 0x1F;
    regs[5] = data_va + (regs[5] & 0x7F);
    if ((regs[0] >> 16) & 1 == 1) {
        const off: u32 = regs[5] - data_va + ((regs[0] >> 8) & 0x1F);
        regs[0] = (regs[0] & 0xFFFFFF00) | ((off *% 0x9D +% 0x21) & 0xFF);
    }
}

/// Even vectors compare a buffer with itself, so every element is equal and the run goes to the
/// count. Odd vectors compare against the buffer 0x80 bytes on, which differs and stops the run.
fn constrainCompare(regs: *[7]u32) void {
    regs[1] &= 0x1F;
    regs[4] = data_va + (regs[4] & 0x7F);
    regs[5] = if (regs[0] & 1 == 0) regs[4] else data_va + 0x80 + (regs[5] & 0x7F);
}

fn constrainLods(regs: *[7]u32) void {
    regs[4] = data_va + (regs[4] & 0x7F);
}

/// With DF set the pointers move down, so both start above the section's first byte.
fn constrainDfCopy(regs: *[7]u32) void {
    regs[4] = data_va + 0x10 + (regs[4] & 0x7F);
    regs[5] = data_va + 0x90 + (regs[5] & 0x7F);
}

const string_cases = [_]Case{
    .{ .name = "rep_movsd_fwd", .bytes = &.{ 0xF3, 0xA5, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainCopy },
    .{ .name = "rep_movsd_overlap", .bytes = &.{ 0xF3, 0xA5, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainOverlap },
    .{ .name = "rep_stosb", .bytes = &.{ 0xF3, 0xAA, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainStore },
    .{ .name = "rep_stosw_66", .bytes = &.{ 0x66, 0xF3, 0xAB, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainStore },
    .{ .name = "repne_scasb", .bytes = &.{ 0xF2, 0xAE, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainScan },
    .{ .name = "repne_scasw_66", .bytes = &.{ 0x66, 0xF2, 0xAF, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainScan },
    .{ .name = "repe_cmpsb", .bytes = &.{ 0xF3, 0xA6, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainCompare },
    .{ .name = "repe_cmpsd", .bytes = &.{ 0xF3, 0xA7, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainCompare },
    .{ .name = "repne_movsb", .bytes = &.{ 0xF2, 0xA4, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainCopy },
    .{ .name = "lodsd_once", .bytes = &.{ 0xAD, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainLods },
    .{ .name = "movsb_df_set", .bytes = &.{ 0xFD, 0xA4, 0xFC, 0xC3 }, .flag_mask = mask_arith, .constrain = &constrainDfCopy },
};

/// Segment-prefix forms (plan 06-07). A cs: prefix on a memory operand lowers flat: the Linux host
/// defines no CS base (plan 06-07 Task 1), so the native CPU reads the same address as the unprefixed
/// form. The oracle runs this case on the same 264 vectors as the others.
const segment_cases = [_]Case{
    .{ .name = "cs_override_flat", .bytes = &.{ 0x2E, 0x8B, 0x05, 0x10, 0x20, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    // push es; pop es; mov eax, ds; mov es, ax; mov ecx, es; push ds; pop edx; movzx edx, dx; ret.
    // The upper half of a pushed selector slot differs between CPUs, so the movzx leaves it out.
    .{ .name = "segment_round_trip", .bytes = &.{ 0x06, 0x07, 0x8C, 0xD8, 0x8E, 0xC0, 0x8C, 0xC1, 0x1E, 0x5A, 0x0F, 0xB7, 0xD2, 0xC3 }, .flag_mask = mask_arith },
    // mov [0x00402150], ds; movzx eax, word [0x00402150]; ret.
    .{ .name = "store_ds_word", .bytes = &.{ 0x8C, 0x1D, 0x50, 0x21, 0x40, 0x00, 0x0F, 0xB7, 0x05, 0x50, 0x21, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "push_pop_fs_gs", .bytes = &.{ 0x0F, 0xA0, 0x0F, 0xA1, 0x0F, 0xA8, 0x0F, 0xA9, 0xC3 }, .flag_mask = mask_arith },
    // push ds; push ecx; les edx, [esp]; pop ecx; pop eax; movzx eax, ax; ret. The same with lds.
    .{ .name = "les_push_pop", .bytes = &.{ 0x1E, 0x51, 0xC4, 0x14, 0x24, 0x59, 0x58, 0x0F, 0xB7, 0xC0, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "lds_push_pop", .bytes = &.{ 0x1E, 0x51, 0xC5, 0x14, 0x24, 0x59, 0x58, 0x0F, 0xB7, 0xC0, 0xC3 }, .flag_mask = mask_arith },
    // Both hosts put the fs base at `.data` (0x00402000).
    .{ .name = "fs_load_abs", .bytes = &.{ 0x64, 0xA1, 0x10, 0x00, 0x00, 0x00, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "fs_load_reg", .bytes = &.{ 0x31, 0xC0, 0x64, 0x8B, 0x00, 0xC3 }, .flag_mask = mask_logic },
    // mov fs:[0x140], ecx; mov edx, [0x00402140]; ret: the store is visible at the linear address.
    .{ .name = "fs_store", .bytes = &.{ 0x64, 0x89, 0x0D, 0x40, 0x01, 0x00, 0x00, 0x8B, 0x15, 0x40, 0x21, 0x40, 0x00, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "fs_push_pop_mem", .bytes = &.{ 0x64, 0xFF, 0x35, 0x20, 0x00, 0x00, 0x00, 0x59, 0xC3 }, .flag_mask = mask_arith },
    // lea eax, fs:[ecx+8]: no segment base.
    .{ .name = "fs_lea", .bytes = &.{ 0x64, 0x8D, 0x41, 0x08, 0xC3 }, .flag_mask = mask_arith },
};

/// `enter` at nesting level 0 (plan 06-08b, D-19). Each case ends in `leave; ret`: the harness calls
/// the case, so esp must be back at the return address before `ret` (a bare `ret` after enter would
/// pop the wrong slot). enter writes no flag, so the mask compares all six.
const enter_cases = [_]Case{
    .{ .name = "enter_frame_0038", .bytes = &.{ 0xC8, 0x38, 0x00, 0x00, 0xC9, 0xC3 }, .flag_mask = mask_arith },
    .{ .name = "enter_zero", .bytes = &.{ 0xC8, 0x00, 0x00, 0x00, 0xC9, 0xC3 }, .flag_mask = mask_arith },
};

/// The full table: the base cases, then the forms added by plans 04-06, 04-07, 06-07 and 06-08b.
pub const cases = base_cases ++ shift_cases ++ muldiv_cases ++ flag_cases ++ string_cases ++ segment_cases ++ enter_cases;

/// Plan 05 cases (indices 73..77). `call_direct_add11` calls `add_11_ret` (index 54) by a rel32
/// displacement; the two indirect calls reach it through eax and through a dword in `.data`.
const add11_index: usize = control_first + 7;
const call_index: usize = 73;
const switch_index: usize = 76;
const loop_index: usize = 77;
/// Slots after the cases, not dispatched: the unresolved-target function, four switch arms, and
/// the switch table (four dwords of arm VAs, each with a HIGHLOW relocation). The fault cases
/// follow them (`fault_slot0`). The constant leaves room for every case added by plans 04-06 and
/// 04-07 (128 cases in all).
const extra_slot0: usize = 176;
comptime {
    std.debug.assert(cases.len <= extra_slot0);
}
const switch_arms: usize = 4;
pub const unres_va: u32 = caseVaAt(extra_slot0);
const arms_va: u32 = caseVaAt(extra_slot0 + 1);
const table_va: u32 = caseVaAt(extra_slot0 + 2);
const data_cell_off: u32 = 0x1F0;
const cell_va: u32 = data_va + data_cell_off;
const reloc_rva: u32 = 0x3000;
/// The loop case: `mov ecx, 70000`, then `dec ecx; jnz` takes its back edge 69999 times per vector.
const loop_back_edges_per_vector: u64 = 69999;

fn le32(v: u32) [4]u8 {
    return .{ @truncate(v), @truncate(v >> 8), @truncate(v >> 16), @truncate(v >> 24) };
}

/// `E8 rel32` at VA `site` to VA `target` (the displacement is measured from the end of the five bytes).
fn callRel32Va(comptime site: u32, comptime target: u32) [5]u8 {
    const rel: u32 = target -% (site + 5);
    return .{ 0xE8, @truncate(rel), @truncate(rel >> 8), @truncate(rel >> 16), @truncate(rel >> 24) };
}

/// `E8 rel32` at the start of the case at index `from` to the case at index `to`.
fn callRel32(comptime from: usize, comptime to: usize) [5]u8 {
    return callRel32Va(caseVaAt(from), caseVaAt(to));
}

const call_add11_bytes = callRel32(call_index, add11_index) ++ [_]u8{ 0x83, 0xC0, 0x01, 0xC3 };
const call_reg_bytes = [_]u8{0xB8} ++ le32(caseVaAt(add11_index)) ++ [_]u8{ 0xFF, 0xD0, 0xC3 };
const call_mem_bytes = [_]u8{ 0xFF, 0x15 } ++ le32(cell_va) ++ [_]u8{0xC3};
// and eax, 3; jmp [eax*4 + table]: the switch reads its target from the table at run time.
const switch_bytes = [_]u8{ 0x83, 0xE0, 0x03, 0xFF, 0x24, 0x85 } ++ le32(table_va);
const loop_yield_bytes = [_]u8{ 0xB9, 0x70, 0x11, 0x01, 0x00, 0x49, 0x75, 0xFD, 0xC3 };

/// Callee-saved registers across a guest call (plan 05 Task 3). `callee_clobber` (index 78) sets
/// ebx, esi, edi and ebp to zero with xor, then adds 1 to eax. `push_call_pop_regs` (index 79)
/// saves the four registers, calls the clobbering callee, restores them and returns. The host
/// callback case (a host calling a guest function) is Phase 9 work and is not here.
const clobber_index: usize = 78;
const push_call_index: usize = 79;
const clobber_bytes = [_]u8{ 0x31, 0xDB, 0x31, 0xF6, 0x31, 0xFF, 0x31, 0xED, 0x83, 0xC0, 0x01, 0xC3 };
// The call sits after the four pushes, four bytes into the case, so its displacement is taken from there.
const push_call_bytes = [_]u8{ 0x53, 0x56, 0x57, 0x55 } ++
    callRel32Va(caseVaAt(push_call_index) + 4, caseVaAt(clobber_index)) ++
    [_]u8{ 0x5D, 0x5F, 0x5E, 0x5B, 0xC3 };

const call_cases = [_]Case{
    .{ .name = "call_direct_add11", .bytes = &call_add11_bytes, .flag_mask = mask_arith },
    .{ .name = "call_indirect_reg", .bytes = &call_reg_bytes, .flag_mask = mask_arith },
    .{ .name = "call_indirect_mem", .bytes = &call_mem_bytes, .flag_mask = mask_arith },
    .{ .name = "switch_and3", .bytes = &switch_bytes, .flag_mask = mask_logic },
    .{ .name = "loop_backedge_yield", .bytes = &loop_yield_bytes, .flag_mask = mask_arith },
    .{ .name = "callee_clobber", .bytes = &clobber_bytes, .flag_mask = mask_arith },
    .{ .name = "push_call_pop_regs", .bytes = &push_call_bytes, .flag_mask = mask_arith },
};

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
    const text_size: u32 = std.mem.alignForward(u32, case_stride * (fault_slot0 + fault_cases.len), 0x200);
    const data_off: usize = 0x400 + @as(usize, text_size);
    const reloc_off: usize = data_off + @as(usize, data_size);
    // One HIGHLOW block for the switch table: its entries are code addresses, so the relocation
    // lets analysis see the table (Phase 3 D-05 reads jump tables from relocation runs).
    var dirs: [6]pe32.DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[5] = .{ .rva = reloc_rva, .size = reloc_block_size };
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
            .{
                .name = ".reloc",
                .virtual_size = reloc_block_size,
                .virtual_address = reloc_rva,
                .size_of_raw_data = 0x200,
                .pointer_to_raw_data = @intCast(reloc_off),
                .characteristics = 0x42000040,
            },
        },
        .dirs = &dirs,
        .file_len = reloc_off + 0x200,
        .image_base = image_base,
        .entry_rva = text_rva,
    });
    for (cases, 0..) |c, i| {
        std.debug.assert(c.bytes.len <= case_stride);
        const at = 0x400 + i * case_stride;
        @memcpy(bytes[at .. at + c.bytes.len], c.bytes);
    }
    for (fault_cases, 0..) |c, i| {
        std.debug.assert(c.bytes.len <= case_stride);
        const at = slotOff(fault_slot0 + i);
        @memcpy(bytes[at .. at + c.bytes.len], c.bytes);
    }
    for (bytes[data_off..][0..@as(usize, data_size)], 0..) |*b, i| b.* = @truncate(i *% 0x9D +% 0x21);
    // The memory-indirect case calls through this dword: the VA of the add-11 callee.
    std.mem.writeInt(u32, bytes[data_off + @as(usize, data_cell_off) ..][0..4], caseVa(add11_index), .little);

    // Slots after the cases: the unresolved-target function (`mov eax, 0x00402010; call eax`, a
    // data address that is no dispatch entry), four arms that each add a constant and return, and
    // the table of the arms' VAs.
    const unres = [_]u8{0xB8} ++ le32(0x00402010) ++ [_]u8{ 0xFF, 0xD0, 0xC3 };
    @memcpy(bytes[slotOff(extra_slot0)..][0..unres.len], &unres);
    for (0..switch_arms) |i| {
        const arm = [_]u8{ 0x83, 0xC0, 0x10 + @as(u8, @intCast(i)), 0xC3 };
        @memcpy(bytes[slotOff(extra_slot0 + 1) + 4 * i ..][0..4], &arm);
        std.mem.writeInt(u32, bytes[slotOff(extra_slot0 + 2) + 4 * i ..][0..4], arms_va + 4 * @as(u32, @intCast(i)), .little);
    }

    // The relocation block: page RVA, block size, then one HIGHLOW entry per site (the absolute
    // operands in the code, the unresolved slot's immediate, then the table dwords), and a zero
    // ABSOLUTE entry when the count is odd so the block is a multiple of four bytes.
    std.mem.writeInt(u32, bytes[reloc_off..][0..4], text_rva, .little);
    std.mem.writeInt(u32, bytes[reloc_off + 4 ..][0..4], reloc_block_size, .little);
    @memset(bytes[reloc_off + 8 ..][0 .. reloc_block_size - 8], 0);
    var k: usize = 0;
    for (abs_operand_fields) |f| {
        putSite(bytes[reloc_off..], k, text_rva + case_stride * @as(u32, @intCast(caseIndexOf(f.name))) + f.off);
        k += 1;
    }
    putSite(bytes[reloc_off..], k, text_rva + case_stride * @as(u32, extra_slot0) + 1);
    k += 1;
    for (0..switch_arms) |i| {
        putSite(bytes[reloc_off..], k, table_va - image_base + 4 * @as(u32, @intCast(i)));
        k += 1;
    }
    return bytes;
}

/// One HIGHLOW entry at index `k` of the relocation block that starts at `block`: type 3 in the high
/// four bits and the offset within the page (the page is `text_rva`) in the low twelve.
fn putSite(block: []u8, k: usize, rva: u32) void {
    std.mem.writeInt(u16, block[8 + 2 * k ..][0..2], @as(u16, @intCast(0x3000 | (rva - text_rva))), .little);
}

/// Index of the case named `name` in `cases`. The name must exist: a missing name is a bug here.
fn caseIndexOf(name: []const u8) usize {
    for (cases, 0..) |c, i| {
        if (std.mem.eql(u8, c.name, name)) return i;
    }
    @panic("corpus: no case with that name");
}

/// Fields in the case code that hold an absolute address: the case's name, and the offset of the
/// 4-byte field inside the case. Each one is a HIGHLOW site, as a linker would emit it, so a rebase
/// moves it with the image (RT-01). The disp32 of a `.data` operand is an address; so is a `mov`
/// immediate that names code or data.
const abs_operand_fields = [_]struct { name: []const u8, off: u32 }{
    .{ .name = "movzx_eax_byte_mem", .off = 3 },
    .{ .name = "movsx_ecx_byte_mem", .off = 3 },
    .{ .name = "movsx_eax_word_mem", .off = 3 },
    .{ .name = "movzx_ecx_word_mem", .off = 3 },
    .{ .name = "xchg_mem_edx", .off = 2 },
    .{ .name = "xchg_mem_edx", .off = 8 },
    .{ .name = "push_mem_pop_esi", .off = 2 },
    .{ .name = "pop_mem_roundtrip", .off = 3 },
    .{ .name = "pop_mem_roundtrip", .off = 9 },
    .{ .name = "call_indirect_reg", .off = 1 },
    .{ .name = "call_indirect_mem", .off = 2 },
    .{ .name = "switch_and3", .off = 6 },
};

/// HIGHLOW entries: the absolute fields, the unresolved slot's immediate, and the switch table dwords.
const reloc_entries: usize = abs_operand_fields.len + 1 + switch_arms;
/// The block size: the 8-byte header and two bytes an entry, padded to a multiple of four.
const reloc_block_size: u32 = std.mem.alignForward(u32, @intCast(8 + 2 * reloc_entries), 4);

/// File offset of the case slot `k` in `.text` (the slots start at the section's file offset).
fn slotOff(k: usize) usize {
    return 0x400 + k * case_stride;
}

/// Vector lines for one case: `<hexVA> <mask> <eflags_in> <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp>`.
/// Vectors 0..7 set eax to each edge value and the rest to 0 with eflags 0x202. Vectors 8..263
/// take seven random registers and eflags = (random & 0x8D5) | 0x202, from one fixed seed.
pub fn writeVectors(w: *std.Io.Writer, va: u32, flag_mask: u32, constrain: ?*const fn (*[7]u32) void) !void {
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
        if (constrain) |f| f(&regs);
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

pub fn exitedOk(term: std.process.Child.Term) bool {
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

/// Run `zig cc` (or any command) with stdout and stderr captured, and fail on a non-zero exit.
pub fn runChecked(gpa: std.mem.Allocator, io: std.Io, argv: []const []const u8) !void {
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
    return runWithFilesEnv(io, dir, argv, stdin_name, stdout_name, stderr_name, null);
}

/// As `runWithFiles`, with the child's environment replaced by `env` when it is not null.
fn runWithFilesEnv(
    io: std.Io,
    dir: std.Io.Dir,
    argv: []const []const u8,
    stdin_name: ?[]const u8,
    stdout_name: []const u8,
    stderr_name: []const u8,
    env: ?*const std.process.Environ.Map,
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
        .environ_map = env,
    });
    return child.wait(io);
}

pub fn joinPath(gpa: std.mem.Allocator, dir_path: []const u8, name: []const u8) ![]u8 {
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
    // The analysis resolves the switch table; the lift takes its resolved sites as input (plan 05).
    // Every case is a seed: analysis walks from the entry point (case 0) only otherwise.
    var built = try inputs.fromLayout(gpa, image, layout, .{ .seeds = &vas });
    defer built.deinit(gpa);
    var analysis = try discover.discover(gpa, built.inputs);
    defer analysis.deinit(gpa);
    const switches = try lift.switchesFrom(gpa, analysis.sites);
    defer gpa.free(switches);
    const switch_va = caseVa(switch_index) + 3; // the jmp starts after `and eax, 3`
    if (!siteResolved(analysis.sites, switch_va)) {
        std.debug.print("lift corpus: analysis does not resolve the switch at 0x{X:0>8}\n", .{switch_va});
        return error.SwitchNotResolved;
    }

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, switches, &lift_err.writer)) {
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
    for (cases, 0..) |c, i| try writeVectors(&vec.writer, caseVa(i), c.flag_mask, c.constrain);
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
        "test/lift/harness.c", "runtime/pe_recomp_rt.c", dispatch_c, module_o, "-o", harness_bin,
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

    // g_cur_func after every vector is the case's own VA: the entry sets it and each call restores it.
    const h_err = try tmp.dir.readFileAlloc(io, "harness.err", gpa, .unlimited);
    defer gpa.free(h_err);
    var eit = std.mem.splitScalar(u8, h_err, '\n');
    var seen: usize = 0;
    while (eit.next()) |line| {
        if (line.len == 0) continue;
        const ci = seen / vectors_per_case;
        var want_buf: [32]u8 = undefined;
        const want = std.fmt.bufPrint(&want_buf, "cur_func=0x{X:0>8}", .{curFuncAfter(ci)}) catch unreachable;
        if (!std.mem.startsWith(u8, line, want)) {
            std.debug.print("lift corpus: g_cur_func after case {s} vector {d}: {s}\n  expected {s}\n", .{
                cases[ci].name, seen % vectors_per_case, line, want,
            });
            return error.CurFuncWrong;
        }
        seen += 1;
    }
    if (seen != expected) {
        std.debug.print("lift corpus: expected {d} cur_func lines, got {d}\n", .{ expected, seen });
        return error.WrongLineCount;
    }
    // Back-edge yield (plan 05): the loop case alone, so its counter starts at zero. Each vector
    // takes 69999 back edges, and the harness yields on every 0x10000th.
    var loop_vec = std.Io.Writer.Allocating.init(gpa);
    defer loop_vec.deinit();
    try writeVectors(&loop_vec.writer, caseVa(loop_index), mask_arith, null);
    try tmp.dir.writeFile(io, .{ .sub_path = "loop_vectors.txt", .data = loop_vec.written() });
    const loop_argv = [_][]const u8{ harness_bin, image_path };
    const l_term = try runWithFiles(io, tmp.dir, &loop_argv, "loop_vectors.txt", "loop.out", "loop.err");
    if (!exitedOk(l_term)) return error.HarnessFailed;
    const l_err = try tmp.dir.readFileAlloc(io, "loop.err", gpa, .unlimited);
    defer gpa.free(l_err);
    const yields = lastYields(l_err) orelse return error.NoYieldReport;
    const want_yields = (loop_back_edges_per_vector * vectors_per_case) / 65536;
    if (yields != want_yields) {
        std.debug.print("lift corpus: yields={d}, expected {d}\n", .{ yields, want_yields });
        return error.YieldCountWrong;
    }

    std.debug.print("lift corpus: {d} cases, {d} vectors, harness and native oracle agree\n", .{ cases.len, index });
    std.debug.print("lift corpus: back-edge yield {d} over {d} back edges\n", .{ yields, loop_back_edges_per_vector * vectors_per_case });
}

/// The g_cur_func a case leaves behind. A call restores the caller's VA. A tail jump does not
/// (RECOMP_ITAIL): the tail target sets it on entry and nothing restores it, so the two tail cases
/// leave the VA of their target, `add_11_ret`.
fn curFuncAfter(ci: usize) u32 {
    const name = cases[ci].name;
    if (std.mem.eql(u8, name, "tail_jmp_add11") or std.mem.eql(u8, name, "fall_tail_inc16")) {
        return caseVa(add11_index);
    }
    return caseVa(ci);
}

/// True when the analysis has a resolved site at `va`.
fn siteResolved(sites: []const discover.Site, va: u32) bool {
    for (sites) |s| {
        if (s.va == va and s.resolved) return true;
    }
    return false;
}

/// The `yields=` count on the last line of the harness's stderr.
fn lastYields(text: []const u8) ?u64 {
    const key = "yields=";
    const at = std.mem.lastIndexOf(u8, text, key) orelse return null;
    var end = at + key.len;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    return std.fmt.parseInt(u64, text[at + key.len .. end], 10) catch null;
}

test "lift corpus: an indirect call to a non-dispatch VA is reported by name and exits 3" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    // Only the unresolved function is lifted and dispatched: its call target 0x00402010 is data.
    const vas = [_]u32{unres_va};
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, &.{}, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "module.ll", .data = w.text() });
    var disp = std.Io.Writer.Allocating.init(gpa);
    defer disp.deinit();
    try writeDispatch(&disp.writer, &vas);
    try tmp.dir.writeFile(io, .{ .sub_path = "dispatch.c", .data = disp.written() });
    var vec = std.Io.Writer.Allocating.init(gpa);
    defer vec.deinit();
    try writeVectors(&vec.writer, unres_va, mask_arith, null);
    try tmp.dir.writeFile(io, .{ .sub_path = "vectors.txt", .data = vec.written() });

    const ll = try joinPath(gpa, dir_path, "module.ll");
    defer gpa.free(ll);
    const module_o = try joinPath(gpa, dir_path, "module.o");
    defer gpa.free(module_o);
    const dispatch_c = try joinPath(gpa, dir_path, "dispatch.c");
    defer gpa.free(dispatch_c);
    const harness_bin = try joinPath(gpa, dir_path, "harness");
    defer gpa.free(harness_bin);
    const cc_module = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", ll, "-o", module_o };
    try runChecked(gpa, io, &cc_module);
    const cc_harness = [_][]const u8{
        "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1",
        "test/lift/harness.c", "runtime/pe_recomp_rt.c", dispatch_c, module_o, "-o", harness_bin,
    };
    try runChecked(gpa, io, &cc_harness);

    // The harness loads the fixture, runs the function, and stops at the unresolved call.
    const image_path = try joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "image.exe", .data = image });
    const argv = [_][]const u8{ harness_bin, image_path };
    const term = try runWithFiles(io, tmp.dir, &argv, "vectors.txt", "unres.out", "unres.err");
    switch (term) {
        .exited => |code| try testing.expectEqual(@as(u8, 3), code),
        else => return error.UnexpectedTermination,
    }
    const out = try tmp.dir.readFileAlloc(io, "unres.out", gpa, .unlimited);
    defer gpa.free(out);
    try testing.expect(std.mem.indexOf(u8, out, "unresolved 0x00402010\n") != null);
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

    // SC4: the lifter never emits a keyword that makes guest arithmetic poison (Pitfall 1), and
    // no target triple or datalayout line (Pitfall 5). The rules are in `lintFinding`.
    if (lintFinding(text)) |f| {
        std.debug.print("lift corpus: lint: {s} on line {d} of the lifted output\n", .{ f.what, f.line });
        return error.LintFailed;
    }

    // Each function has at least one exit, and every `ret void` (an exit or a tail call) is
    // preceded by the flag publication. A function may have several exits or tails (plan 04-04).
    // A call publishes too (plan 05): every direct and indirect guest call publishes before it.
    // The back-edge yield hook is an indirect call with no publication; each one has a `yc` label.
    const rets = std.mem.count(u8, text, "  ret void\n");
    const publishes = std.mem.count(u8, text, "store i32 8, ptr @g_flag_k, align 4\n");
    const direct_calls = std.mem.count(u8, text, "\n  call void @sub_");
    const indirect_calls = std.mem.count(u8, text, "\n  call void %t") - std.mem.count(u8, text, "\nyc");
    // An indirect tail publishes once and returns twice: its musttail and its miss (plan 06-02). The
    // miss return needs no publication of its own, so it is one ret more than the publishes account for.
    const indirect_tails = std.mem.count(u8, text, "  musttail call void %t");
    try testing.expect(rets >= vas.len);
    try testing.expectEqual(rets + direct_calls + indirect_calls, publishes + indirect_tails);
}

/// The status flags, in the order the corpus masks use them (EFLAGS bit positions).
const status_bits = [_]u32{ decode.cpu_cf, decode.cpu_pf, decode.cpu_af, decode.cpu_zf, decode.cpu_sf, decode.cpu_of };

/// Flags the corpus compares although the decoder reports them undefined after the case's last write.
/// Each entry names the case, the bits, and why the comparison stands. The native CPU is the ground
/// truth, and every entry's flag matches it on every vector, so the decoder data is the side that
/// disagrees (a finding for the summary, not a corpus error):
///   - shl, rol and rcl by one (D0 and D1 forms): Zydis reports OF undefined. The SDM defines OF for
///     a count of one (OF = MSB(result) XOR CF for shl and rcl, and the rotate's own rule).
///   - sbb: Zydis reports AF undefined. The SDM defines AF for SBB (it is set as for SUB).
///   - shl by cl when cl is zero at run time: the count is zero on this case, so OF is unchanged from
///     the `and` before it, and the decoder's undefined OF describes a count above zero.
const exemptions = [_]struct { name: []const u8, bits: u32 }{
    .{ .name = "shl_al_1", .bits = decode.cpu_of },
    .{ .name = "rol_eax_1", .bits = decode.cpu_of },
    .{ .name = "rcl_bl_1", .bits = decode.cpu_of },
    .{ .name = "sbb_ah_cl", .bits = decode.cpu_af },
    .{ .name = "shl_eax_cl_zero", .bits = decode.cpu_of },
};

// Plan 04-07: the decoder's flag masks agree with the corpus. For each case, walk its instructions
// and track, per status flag, the last instruction that wrote it. A flag the corpus compares must
// not be one that its last writer leaves undefined (the decoder reports those per instruction).
// Narrower masks are allowed; a flag whose last write was defined is not checked.
test "lift corpus: the decoder's undefined flags are never compared by a case mask" {
    var failures: usize = 0;
    for (cases) |c| {
        var last_undefined: [status_bits.len]bool = @splat(false);
        var written: [status_bits.len]bool = @splat(false);
        var off: usize = 0;
        while (off < c.bytes.len) {
            const r = decode.decodeOne(c.bytes[off..], caseVa(0) + @as(u32, @intCast(off)));
            if (!r.ok) {
                std.debug.print("lift corpus: {s}: undecodable byte at offset {d}\n", .{ c.name, off });
                failures += 1;
                break;
            }
            const m = decode.cpuFlagMasks(&r.insn);
            // A flag is written when Zydis reports it modified, set to 0 or 1, or undefined.
            const wrote = m.modified | m.set0 | m.set1 | m.undefined;
            for (status_bits, 0..) |bit, i| {
                if (wrote & bit != 0) {
                    written[i] = true;
                    last_undefined[i] = (m.undefined & bit) != 0;
                }
            }
            off += r.insn.length;
        }
        for (status_bits, 0..) |bit, i| {
            if (!written[i] or !last_undefined[i]) continue;
            if (c.flag_mask & bit == 0) continue;
            var exempt = false;
            for (exemptions) |e| {
                if (std.mem.eql(u8, e.name, c.name) and e.bits & bit != 0) exempt = true;
            }
            if (exempt) continue;
            std.debug.print("lift corpus: {s} compares flag bit 0x{X}, which its last writer leaves undefined\n", .{ c.name, bit });
            failures += 1;
        }
    }
    try testing.expectEqual(@as(usize, 0), failures);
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
    try writeVectors(&out.writer, 0x00401000, 0, null);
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

// ---- Shared runners: a lifted function against the native oracle (corpus and game tests) ----

/// The harness binary for one lifted module: the dispatch table for `vas`, the module at `ll_path`,
/// and the harness source. `tag` keeps the file names apart when two are built in one directory.
/// `dir_path` is the real path of `dir`. Returns the binary's path, owned by the caller.
pub fn buildHarness(
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    dir_path: []const u8,
    ll_path: []const u8,
    vas: []const u32,
    tag: []const u8,
) ![]u8 {
    const disp_name = try std.fmt.allocPrint(gpa, "dispatch_{s}.c", .{tag});
    defer gpa.free(disp_name);
    const obj_name = try std.fmt.allocPrint(gpa, "module_{s}.o", .{tag});
    defer gpa.free(obj_name);
    const bin_name = try std.fmt.allocPrint(gpa, "harness_{s}", .{tag});
    defer gpa.free(bin_name);

    var disp = std.Io.Writer.Allocating.init(gpa);
    defer disp.deinit();
    try writeDispatch(&disp.writer, vas);
    try dir.writeFile(io, .{ .sub_path = disp_name, .data = disp.written() });

    const disp_path = try joinPath(gpa, dir_path, disp_name);
    defer gpa.free(disp_path);
    const obj_path = try joinPath(gpa, dir_path, obj_name);
    defer gpa.free(obj_path);
    const bin_path = try joinPath(gpa, dir_path, bin_name);
    errdefer gpa.free(bin_path);

    const cc_module = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", ll_path, "-o", obj_path };
    try runChecked(gpa, io, &cc_module);
    const cc_harness = [_][]const u8{
        "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1", "test/lift/harness.c", "runtime/pe_recomp_rt.c", disp_path, obj_path, "-o", bin_path,
    };
    try runChecked(gpa, io, &cc_harness);
    return bin_path;
}

/// The native i386 oracle, built into `dir_path`. Returns its path, owned by the caller.
pub fn buildOracle(gpa: std.mem.Allocator, io: std.Io, dir_path: []const u8) ![]u8 {
    const bin = try joinPath(gpa, dir_path, "oracle32");
    errdefer gpa.free(bin);
    const argv = [_][]const u8{ "zig", "cc", "-target", "x86-linux-musl", "-static", "-O1", "test/lift/oracle32.c", "-o", bin };
    try runChecked(gpa, io, &argv);
    return bin;
}

/// The vector lines for one function (see `writeVectors`). The caller frees the slice.
pub fn vectorText(gpa: std.mem.Allocator, va: u32, flag_mask: u32, constrain: ?*const fn (*[7]u32) void) ![]u8 {
    var a = std.Io.Writer.Allocating.init(gpa);
    defer a.deinit();
    try writeVectors(&a.writer, va, flag_mask, constrain);
    return gpa.dupe(u8, a.written());
}

/// One run of a harness or the oracle over a vector file.
pub const Ran = struct {
    /// The stdout lines. Owned by the caller.
    out: []u8,
    /// True when the process exited with status 0 (a fault or a signal is false).
    exited_ok: bool,
    /// The signal that ended the process, or null when it exited on its own.
    signal: ?std.posix.SIG,

    pub fn deinit(self: Ran, gpa: std.mem.Allocator) void {
        gpa.free(self.out);
    }
};

/// Run `bin` (the harness or the oracle) on the image file `image_path`, with `vectors` on stdin.
/// The vector text, stdout and stderr are files named by `tag` in `dir`.
pub fn runTool(
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    bin: []const u8,
    image_path: []const u8,
    vectors: []const u8,
    tag: []const u8,
) !Ran {
    const vec_name = try std.fmt.allocPrint(gpa, "vec_{s}.txt", .{tag});
    defer gpa.free(vec_name);
    const out_name = try std.fmt.allocPrint(gpa, "out_{s}.txt", .{tag});
    defer gpa.free(out_name);
    const err_name = try std.fmt.allocPrint(gpa, "err_{s}.txt", .{tag});
    defer gpa.free(err_name);
    try dir.writeFile(io, .{ .sub_path = vec_name, .data = vectors });
    const argv = [_][]const u8{ bin, image_path };
    const term = try runWithFiles(io, dir, &argv, vec_name, out_name, err_name);
    const out = try dir.readFileAlloc(io, out_name, gpa, .unlimited);
    return .{ .out = out, .exited_ok = exitedOk(term), .signal = endingSignal(term) };
}

/// Number of lines in `text` that end with a newline.
pub fn lineCount(text: []const u8) usize {
    return std.mem.count(u8, text, "\n");
}

/// The first line where `a` and `b` differ, with its 1-based number, or null when they are equal.
pub const Diff = struct { line: usize, a: []const u8, b: []const u8 };

pub fn firstDiff(a: []const u8, b: []const u8) ?Diff {
    var ia = std.mem.splitScalar(u8, a, '\n');
    var ib = std.mem.splitScalar(u8, b, '\n');
    var n: usize = 0;
    while (true) {
        const la = ia.next();
        const lb = ib.next();
        if (la == null and lb == null) return null;
        n += 1;
        const xa = la orelse "";
        const xb = lb orelse "";
        if (!std.mem.eql(u8, xa, xb)) return .{ .line = n, .a = xa, .b = xb };
    }
}

/// Require that the lifted run and the native run both exit 0 and agree on every vector, one line
/// per vector. On a difference, print the first differing line and fail.
pub fn requireAgree(label: []const u8, lifted: Ran, native: Ran) !void {
    if (!lifted.exited_ok) {
        std.debug.print("{s}: the lifted harness did not exit 0\n", .{label});
        return error.LiftedFailed;
    }
    if (!native.exited_ok) {
        std.debug.print("{s}: the native oracle did not exit 0\n", .{label});
        return error.NativeFailed;
    }
    if (lineCount(native.out) != vectors_per_case) {
        std.debug.print("{s}: expected {d} result lines, got {d}\n", .{ label, vectors_per_case, lineCount(native.out) });
        return error.WrongLineCount;
    }
    if (firstDiff(lifted.out, native.out)) |d| {
        std.debug.print("{s}: MISMATCH at vector {d}\n  lifted: {s}\n  native: {s}\n", .{ label, d.line - 1, d.a, d.b });
        return error.Diverged;
    }
}

/// The lifted module for the function at `va` (in the coordinates of `bytes`), seeded at `va`: the
/// analysis and emission `lift` runs with no config. The caller frees the slice.
pub fn liftModuleText(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout, va: u32) ![]u8 {
    const seeds = [_]u32{va};
    var built = try inputs.fromLayout(gpa, bytes, layout, .{ .seeds = &seeds });
    defer built.deinit(gpa);
    var analysis = try discover.discover(gpa, built.inputs);
    defer analysis.deinit(gpa);
    var starts: std.ArrayList(u32) = .empty;
    defer starts.deinit(gpa);
    for (analysis.functions) |f| try starts.append(gpa, f.va);
    const switches = try lift.switchesFrom(gpa, analysis.sites);
    defer gpa.free(switches);
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    const vas = [_]u32{va};
    if (!lift.emitModule(gpa, &w, bytes, layout, &vas, starts.items, switches, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }
    return gpa.dupe(u8, w.text());
}

/// The case the shifted-base test lifts: it reads a data byte through an absolute disp32, which is a
/// HIGHLOW site. A rebase that misses the site reads the wrong address (the negative control).
const shift_case_name = "movzx_eax_byte_mem";

/// Index, in ascending order, of the HIGHLOW site at `rva` in `bytes` (the order `rebaseOpts` uses).
fn siteIndexOf(gpa: std.mem.Allocator, bytes: []const u8, layout: pe32.Layout, rva: u32) !usize {
    const sites = try relocs.highlowSites(gpa, bytes, layout);
    defer gpa.free(sites);
    for (sites, 0..) |s, i| {
        if (s == rva) return i;
    }
    return error.NoSuchSite;
}

/// "0x" and eight lower-case hex digits, the manifest's form.
fn hexLower(gpa: std.mem.Allocator, v: u32) ![]u8 {
    return std.fmt.allocPrint(gpa, "0x{x:0>8}", .{v});
}

test "lift corpus: a case reading through an absolute address matches the native oracle at shifted bases" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    const ci = caseIndexOf(shift_case_name);
    const mask = cases[ci].flag_mask;
    const linked_va = caseVa(ci);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root);
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/fixture.exe", .data = image });
    const fixture_path = try joinPath(gpa, root, "in/fixture.exe");
    defer gpa.free(fixture_path);
    // The case is not the entry, so the analysis needs its seed. The config seeds it at the linked base.
    const linked_hex = try hexLower(gpa, linked_va);
    defer gpa.free(linked_hex);
    const cfg_text = try std.fmt.allocPrint(gpa, "[seeds]\nfunctions = [{s}]\n", .{linked_hex});
    defer gpa.free(cfg_text);
    try tmp.dir.writeFile(io, .{ .sub_path = "lift.toml", .data = cfg_text });
    const cfg_path = try joinPath(gpa, root, "lift.toml");
    defer gpa.free(cfg_path);

    const oracle = try buildOracle(gpa, io, root);
    defer gpa.free(oracle);

    // The native reference: the original fixture at its linked base.
    const vec_linked = try vectorText(gpa, linked_va, mask, null);
    defer gpa.free(vec_linked);
    const native_linked = try runTool(gpa, io, tmp.dir, oracle, fixture_path, vec_linked, "native_linked");
    defer native_linked.deinit(gpa);
    if (!native_linked.exited_ok) return error.NativeFailed;

    const bases = [_]u32{ 0x10000000, 0x20000000 };
    for (bases) |base| {
        const tag = try std.fmt.allocPrint(gpa, "b{x}", .{base});
        defer gpa.free(tag);
        const delta = base -% image_base;
        const va = linked_va +% delta;
        const out_name = try std.fmt.allocPrint(gpa, "out_{s}", .{tag});
        defer gpa.free(out_name);
        const out_dir = try joinPath(gpa, root, out_name);
        defer gpa.free(out_dir);

        // 1. The CLI lift at this base: image.exe (rebased), the module and the manifest.
        const base_hex = try hexLower(gpa, base);
        defer gpa.free(base_hex);
        const va_hex = try hexLower(gpa, linked_va);
        defer gpa.free(va_hex);
        const args = [_][]const u8{ fixture_path, "--function", va_hex, "--base", base_hex, "--config", cfg_path, "--out", out_dir };
        var out_buf = std.Io.Writer.Allocating.init(gpa);
        defer out_buf.deinit();
        var err_buf = std.Io.Writer.Allocating.init(gpa);
        defer err_buf.deinit();
        const rc = lift.runWith(io, gpa, &out_buf.writer, &err_buf.writer, &args);
        if (rc != 0) {
            std.debug.print("lift corpus: shifted {s} lift exited {d}: {s}", .{ tag, rc, err_buf.written() });
            return error.LiftRefused;
        }

        // 2. The manifest records both bases and the delta.
        const man_path = try std.fmt.allocPrint(gpa, "{s}/manifest.txt", .{out_name});
        defer gpa.free(man_path);
        const man = try tmp.dir.readFileAlloc(io, man_path, gpa, .unlimited);
        defer gpa.free(man);
        const want_linked = try std.fmt.allocPrint(gpa, "linked_image_base=0x{x:0>8}\n", .{base});
        defer gpa.free(want_linked);
        const want_delta = try std.fmt.allocPrint(gpa, "delta=0x{x:0>8}\n", .{delta});
        defer gpa.free(want_delta);
        try testing.expect(std.mem.indexOf(u8, man, "original_image_base=0x00400000\n") != null);
        try testing.expect(std.mem.indexOf(u8, man, want_linked) != null);
        try testing.expect(std.mem.indexOf(u8, man, want_delta) != null);

        // 3. The lifted module against the native oracle, both on the rebased image at this base.
        const ll_path = try std.fmt.allocPrint(gpa, "{s}/sub_{X:0>8}.ll", .{ out_dir, va });
        defer gpa.free(ll_path);
        const harness = try buildHarness(gpa, io, tmp.dir, root, ll_path, &.{va}, tag);
        defer gpa.free(harness);
        const image_b = try joinPath(gpa, out_dir, "image.exe");
        defer gpa.free(image_b);
        const vec_b = try vectorText(gpa, va, mask, null);
        defer gpa.free(vec_b);
        const lifted_tag = try std.fmt.allocPrint(gpa, "lifted_{s}", .{tag});
        defer gpa.free(lifted_tag);
        const native_tag = try std.fmt.allocPrint(gpa, "native_{s}", .{tag});
        defer gpa.free(native_tag);
        var lifted = try runTool(gpa, io, tmp.dir, harness, image_b, vec_b, lifted_tag);
        defer lifted.deinit(gpa);
        var native = try runTool(gpa, io, tmp.dir, oracle, image_b, vec_b, native_tag);
        defer native.deinit(gpa);
        const label = try std.fmt.allocPrint(gpa, "shifted {s}", .{tag});
        defer gpa.free(label);
        try requireAgree(label, lifted, native);

        // 4. The rebase does not change the native result: the rebased run equals the linked run.
        if (firstDiff(native.out, native_linked.out)) |d| {
            std.debug.print("lift corpus: rebase to {s} changed the native result at line {d}\n", .{ tag, d.line });
            return error.RebaseChangedResult;
        }

        // 5. Negative control: skip the HIGHLOW site of the absolute operand, lift and run that image.
        // The lifted read goes to the unrebased address, which the harness does not map. The run must
        // differ from the native result (a crash counts as a difference); if it matches, the test is
        // not able to fail and it fails.
        const site_rva = linked_va - image_base + 3;
        const site_index = try siteIndexOf(gpa, image, layout, site_rva);
        const skipped = try rebase.rebaseOpts(gpa, image, layout, base, .{ .skip_site = site_index });
        defer skipped.deinit(gpa);
        var skip_info_diag: pe32.Diag = .{};
        const skip_info = try pe32.identify(skipped.bytes, &skip_info_diag);
        const skip_layout = try pe32.readLayout(gpa, skipped.bytes, skip_info);
        defer skip_layout.deinit(gpa);
        const skip_ll = try liftModuleText(gpa, skipped.bytes, skip_layout, va);
        defer gpa.free(skip_ll);
        const skip_tag = try std.fmt.allocPrint(gpa, "skip_{s}", .{tag});
        defer gpa.free(skip_tag);
        const skip_ll_name = try std.fmt.allocPrint(gpa, "{s}.ll", .{skip_tag});
        defer gpa.free(skip_ll_name);
        try tmp.dir.writeFile(io, .{ .sub_path = skip_ll_name, .data = skip_ll });
        const skip_ll_path = try joinPath(gpa, root, skip_ll_name);
        defer gpa.free(skip_ll_path);
        const skip_harness = try buildHarness(gpa, io, tmp.dir, root, skip_ll_path, &.{va}, skip_tag);
        defer gpa.free(skip_harness);
        const skip_image_name = try std.fmt.allocPrint(gpa, "{s}.exe", .{skip_tag});
        defer gpa.free(skip_image_name);
        try tmp.dir.writeFile(io, .{ .sub_path = skip_image_name, .data = skipped.bytes });
        const skip_image = try joinPath(gpa, root, skip_image_name);
        defer gpa.free(skip_image);
        const skip_run = try runTool(gpa, io, tmp.dir, skip_harness, skip_image, vec_b, skip_tag);
        defer skip_run.deinit(gpa);
        if (skip_run.signal) |sig| {
            // The unrebased read address is not mapped, so the harness faults. Any other signal is a bug.
            if (sig != .SEGV) {
                std.debug.print("lift corpus: negative control {s}: the skipped run ended by {t}, not SEGV\n", .{ tag, sig });
                return error.NegativeControlWrongSignal;
            }
            std.debug.print("lift corpus: negative control {s}: skipped site at RVA 0x{X:0>8}: the lifted run faults (SEGV), a difference from the native result\n", .{ tag, site_rva });
        } else if (!skip_run.exited_ok) {
            std.debug.print("lift corpus: negative control {s}: skipped site at RVA 0x{X:0>8}: the lifted run exits nonzero, a difference\n", .{ tag, site_rva });
        } else if (firstDiff(skip_run.out, native.out)) |d| {
            std.debug.print("lift corpus: negative control {s}: skipped site at RVA 0x{X:0>8} differs at vector {d}\n  skipped: {s}\n  native:  {s}\n", .{ tag, site_rva, d.line - 1, d.a, d.b });
        } else {
            std.debug.print("lift corpus: negative control {s}: skipped site at RVA 0x{X:0>8} did NOT change the result\n", .{ tag, site_rva });
            return error.NegativeControlPassed;
        }
        std.debug.print("lift corpus: shifted base {s}: lifted matches the native oracle on the rebased image, {d} vectors; the rebased native result equals the linked result\n", .{ tag, vectors_per_case });
    }
}

/// The signal that ended the process, or null when it exited on its own.
fn endingSignal(term: std.process.Child.Term) ?std.posix.SIG {
    return switch (term) {
        .signal => |sig| sig,
        else => null,
    };
}

// Faulting cases (plan 04-06 task 2). A fault stops its process, so each case runs alone and must
// end by a signal on both sides: the lifted harness by the trap (SIGILL) and the native oracle by
// its own fault (SIGFPE). The test checks abnormal termination, not which signal.
test "lift corpus: fault cases end by a signal on the lifted harness and on the native oracle" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    var vas: [fault_cases.len]u32 = undefined;
    for (&vas, 0..) |*v, i| v.* = caseVa(fault_slot0 + i);

    var built = try inputs.fromLayout(gpa, image, layout, .{ .seeds = &vas });
    defer built.deinit(gpa);
    var analysis = try discover.discover(gpa, built.inputs);
    defer analysis.deinit(gpa);
    const switches = try lift.switchesFrom(gpa, analysis.sites);
    defer gpa.free(switches);

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, switches, &lift_err.writer)) {
        std.debug.print("lift corpus: fault cases refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }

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
        "test/lift/harness.c", "runtime/pe_recomp_rt.c", dispatch_c, module_o, "-o", harness_bin,
    };
    try runChecked(gpa, io, &cc_harness);
    const cc_oracle = [_][]const u8{ "zig", "cc", "-target", "x86-linux-musl", "-static", "-O1", "test/lift/oracle32.c", "-o", oracle_bin };
    try runChecked(gpa, io, &cc_oracle);

    for (fault_cases, 0..) |c, i| {
        var line_buf: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "{x} 0 202 0 0 0 0 0 0 0\n", .{vas[i]});
        try tmp.dir.writeFile(io, .{ .sub_path = "fault.txt", .data = line });

        const harness_argv = [_][]const u8{ harness_bin, image_path };
        const h_term = try runWithFiles(io, tmp.dir, &harness_argv, "fault.txt", "fh.out", "fh.err");
        const h_sig = endingSignal(h_term) orelse {
            std.debug.print("lift corpus: lifted {s} did not end by a signal\n", .{c.name});
            return error.FaultNotSignalled;
        };
        const oracle_argv = [_][]const u8{ oracle_bin, image_path };
        const o_term = try runWithFiles(io, tmp.dir, &oracle_argv, "fault.txt", "fo.out", "fo.err");
        const o_sig = endingSignal(o_term) orelse {
            std.debug.print("lift corpus: native {s} did not end by a signal\n", .{c.name});
            return error.FaultNotSignalled;
        };
        std.debug.print("lift corpus: {s}: lifted ended by {t}, native ended by {t}\n", .{ c.name, h_sig, o_sig });
    }
}

/// Words that make some guest arithmetic yield poison in LLVM (Pitfall 1). The lifter emits none.
const banned_words = [_][]const u8{ "nsw", "nuw", "exact", "inbounds", "nneg", "disjoint", "samesign" };

/// A lint finding: the banned word (or "target line") and the 1-based line it is on.
const LintFinding = struct { what: []const u8, line: usize };

/// Scan `text` one line at a time. A comment line (first non-space character `;`) is not scanned.
/// A banned word is a whole-word match in any other line. A line whose first non-space text is
/// `target triple` or `target datalayout` is a finding too (Pitfall 5: zig cc sets the target).
/// Returns the first finding, or null.
fn lintFinding(text: []const u8) ?LintFinding {
    var it = std.mem.splitScalar(u8, text, '\n');
    var line_no: usize = 0;
    while (it.next()) |raw| {
        line_no += 1;
        const line = std.mem.trimStart(u8, raw, " \t");
        if (line.len == 0 or line[0] == ';') continue;
        if (std.mem.startsWith(u8, line, "target triple") or std.mem.startsWith(u8, line, "target datalayout")) {
            return .{ .what = "target line", .line = line_no };
        }
        for (banned_words) |bad| {
            if (hasWord(line, bad)) return .{ .what = bad, .line = line_no };
        }
    }
    return null;
}

test "lift corpus: lint flags a banned word or a target line in code, and not in a comment" {
    const bad = "define void @f() {\n  %a = add nsw i32 1, 2\n  ret void\n}\n";
    const f1 = lintFinding(bad) orelse return error.LintMissed;
    try testing.expectEqualStrings("nsw", f1.what);
    try testing.expectEqual(@as(usize, 2), f1.line);

    const f2 = lintFinding("target triple = \"x86_64-unknown-linux\"\n") orelse return error.LintMissed;
    try testing.expectEqualStrings("target line", f2.what);
    const f3 = lintFinding("  target datalayout = \"e\"\n") orelse return error.LintMissed;
    try testing.expectEqualStrings("target line", f3.what);

    try testing.expect(lintFinding("; nsw, exact and inbounds are banned in output\n  ret void\n") == null);
}

/// The corpus module text: every case lifted into one module, seeded as the corpus runner seeds it.
/// The caller frees the returned slice.
fn corpusModule(gpa: std.mem.Allocator) ![]u8 {
    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);
    var vas: [cases.len]u32 = undefined;
    for (&vas, 0..) |*v, i| v.* = caseVa(i);
    var built = try inputs.fromLayout(gpa, image, layout, .{ .seeds = &vas });
    defer built.deinit(gpa);
    var analysis = try discover.discover(gpa, built.inputs);
    defer analysis.deinit(gpa);
    const switches = try lift.switchesFrom(gpa, analysis.sites);
    defer gpa.free(switches);
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, switches, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }
    return gpa.dupe(u8, w.text());
}

/// `zig cc -c -O2` on `ll_name` in `dir`, writing `obj_name` there. Returns the object's bytes.
fn compileModuleObject(gpa: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, dir_path: []const u8, ll_name: []const u8, obj_name: []const u8) ![]u8 {
    const ll = try joinPath(gpa, dir_path, ll_name);
    defer gpa.free(ll);
    const obj = try joinPath(gpa, dir_path, obj_name);
    defer gpa.free(obj);
    const argv = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", ll, "-o", obj };
    try runChecked(gpa, io, &argv);
    return dir.readFileAlloc(io, obj_name, gpa, .unlimited);
}

test "lift corpus: two runs give byte-identical module text and object file" {
    const gpa = testing.allocator;
    const io = testing.io;

    const text_a = try corpusModule(gpa);
    defer gpa.free(text_a);
    const text_b = try corpusModule(gpa);
    defer gpa.free(text_b);
    try testing.expectEqualSlices(u8, text_a, text_b);
    if (lintFinding(text_a)) |f| {
        std.debug.print("lift corpus: lint: {s} on line {d} of the corpus module\n", .{ f.what, f.line });
        return error.LintFailed;
    }

    var tmp_a = testing.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = testing.tmpDir(.{});
    defer tmp_b.cleanup();
    const dir_a = try tmp_a.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_a);
    const dir_b = try tmp_b.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_b);
    try tmp_a.dir.writeFile(io, .{ .sub_path = "module.ll", .data = text_a });
    try tmp_b.dir.writeFile(io, .{ .sub_path = "module.ll", .data = text_b });

    const obj_a = try compileModuleObject(gpa, io, tmp_a.dir, dir_a, "module.ll", "module.o");
    defer gpa.free(obj_a);
    const obj_b = try compileModuleObject(gpa, io, tmp_b.dir, dir_b, "module.ll", "module.o");
    defer gpa.free(obj_b);
    try testing.expect(obj_a.len > 0);
    try testing.expectEqualSlices(u8, obj_a, obj_b);
    std.debug.print("lift corpus: module text {d} bytes and object {d} bytes identical across two runs\n", .{ text_a.len, obj_a.len });
}

/// The lines of `git status --short`, or null when git is not available or this is not a repository.
fn gitStatusLines(gpa: std.mem.Allocator) !?[]u8 {
    const res = std.process.run(gpa, testing.io, .{ .argv = &.{ "git", "status", "--short" } }) catch return null;
    defer gpa.free(res.stderr);
    if (!exitedOk(res.term)) {
        gpa.free(res.stdout);
        return null;
    }
    return res.stdout;
}

/// The first line of `after` that `before` does not contain, or null.
fn addedLine(before: []const u8, after: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, after, '\n');
    while (it.next()) |line| {
        if (line.len == 0) continue;
        if (std.mem.indexOf(u8, before, line) == null) return line;
    }
    return null;
}

test "lift corpus: two CLI runs give byte-identical sub_*.ll and manifest, and add no repository file" {
    const gpa = testing.allocator;
    const io = testing.io;

    const before = try gitStatusLines(gpa);
    defer if (before) |b| gpa.free(b);
    if (before == null) std.debug.print("lift corpus: git is not available; the repository check is skipped\n", .{});

    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(root);
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try joinPath(gpa, root, "in/game.exe");
    defer gpa.free(exe);

    // Case 0 is the entry, so the analysis reports it without a seed. Default base 0x10000000.
    var man: [2][]u8 = undefined;
    var ll: [2][]u8 = undefined;
    for (0..2) |run| {
        const out_name = if (run == 0) "out1" else "out2";
        const out_dir = try joinPath(gpa, root, out_name);
        defer gpa.free(out_dir);
        const args = [_][]const u8{ exe, "--function", "0x00401000", "--out", out_dir };
        var out_buf = std.Io.Writer.Allocating.init(gpa);
        defer out_buf.deinit();
        var err_buf = std.Io.Writer.Allocating.init(gpa);
        defer err_buf.deinit();
        const code = lift.runWith(io, gpa, &out_buf.writer, &err_buf.writer, &args);
        if (code != 0) {
            std.debug.print("lift corpus: CLI run {d} exited {d}: {s}", .{ run, code, err_buf.written() });
            return error.LiftRefused;
        }
        const sub = try std.fs.path.join(gpa, &.{ out_dir, "sub_10001000.ll" });
        defer gpa.free(sub);
        ll[run] = try std.Io.Dir.cwd().readFileAlloc(io, sub, gpa, .unlimited);
        const mpath = try std.fs.path.join(gpa, &.{ out_dir, "manifest.txt" });
        defer gpa.free(mpath);
        man[run] = try std.Io.Dir.cwd().readFileAlloc(io, mpath, gpa, .unlimited);
    }
    defer for (0..2) |run| {
        gpa.free(ll[run]);
        gpa.free(man[run]);
    };
    try testing.expectEqualSlices(u8, ll[0], ll[1]);
    try testing.expectEqualSlices(u8, man[0], man[1]);
    if (lintFinding(ll[0])) |f| {
        std.debug.print("lift corpus: lint: {s} on line {d} of sub_10001000.ll\n", .{ f.what, f.line });
        return error.LintFailed;
    }
    if (lintFinding(man[0])) |f| {
        std.debug.print("lift corpus: lint: {s} on line {d} of manifest.txt\n", .{ f.what, f.line });
        return error.LintFailed;
    }

    const after = try gitStatusLines(gpa);
    defer if (after) |a| gpa.free(a);
    if (before != null and after != null) {
        if (addedLine(before.?, after.?)) |line| {
            std.debug.print("lift corpus: the test run added a repository entry: {s}\n", .{line});
            return error.RepositoryChanged;
        }
    }
    std.debug.print("lift corpus: CLI sub_10001000.ll ({d} bytes) and manifest.txt identical across two runs\n", .{ll[0].len});
}

/// The externals the recomp32 profile declares, in emitter order. The eight registers, g_mem_base,
/// the flag words and g_cur_func are recomp_types.h names (profile_recomp32.zig names each header);
/// g_backedges, recomp_yield_hook, recomp_lookup and pe_recomp_unresolved are the interop names the
/// Phase 4 plans added (plan 05 records them). pe_recomp_entry_word is the entry guard's status word (plan 06-08b,
/// D-20). A change to either list fails this test.
const expected_externs = [_][]const u8{
    "@g_eax = external global i32",
    "@g_ecx = external global i32",
    "@g_edx = external global i32",
    "@g_ebx = external global i32",
    "@g_esp = external global i32",
    "@g_ebp = external global i32",
    "@g_esi = external global i32",
    "@g_edi = external global i32",
    "@g_mem_base = external global i64",
    "@g_flag_k = external global i32",
    "@g_flag_a = external global i32",
    "@g_flag_b = external global i32",
    "@g_flag_cf = external global i32",
    "@g_cur_func = external global i32",
    "@g_backedges = external global i32",
    "@recomp_yield_hook = external global ptr",
    "@recomp_is_import = external global ptr",
    "declare ptr @recomp_lookup_manual(i32)",
    "declare ptr @recomp_lookup(i32)",
    "declare ptr @recomp_lookup_import(i32)",
    "declare void @pe_recomp_unresolved(i32)",
    "declare i32 @pe_recomp_entry_word(i32, i32, i32, i32)",
};

test "interop: the emitted externs are exactly the recomp32 list, and the function is void()" {
    const gpa = testing.allocator;
    const image = try buildFixture(gpa);
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    // One straight-line case (mov eax, imm32; ret), lifted alone: no analysis is needed.
    const one = [_]u32{caseVa(0)};
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &one, &one, &.{}, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }
    const t = w.text();

    // Every external and host declare line, in order, must equal the expected list; a missing line,
    // an extra line or a changed type fails. LLVM intrinsic declares (`@llvm.`, used by the flag and
    // ALU formulas) are not host interface, so they are skipped; the prelude's `llvm.trap` is one.
    var k: usize = 0;
    var lines = std.mem.splitScalar(u8, t, '\n');
    while (lines.next()) |line| {
        const is_extern = std.mem.indexOf(u8, line, " = external global ") != null;
        const is_declare = std.mem.startsWith(u8, line, "declare ") and std.mem.indexOf(u8, line, "@llvm.") == null;
        if (!is_extern and !is_declare) continue;
        if (k >= expected_externs.len or !std.mem.eql(u8, line, expected_externs[k])) {
            std.debug.print("lift corpus: extern #{d} is '{s}', expected '{s}'\n", .{
                k,
                line,
                if (k < expected_externs.len) expected_externs[k] else "(none)",
            });
            return error.ExternSetMismatch;
        }
        k += 1;
    }
    if (k != expected_externs.len) {
        std.debug.print("lift corpus: {d} externs emitted, {d} expected\n", .{ k, expected_externs.len });
        return error.ExternSetMismatch;
    }

    // The function is defined as void() at its VA, with no parameters and no return value.
    var def_buf: [64]u8 = undefined;
    const def_line = try std.fmt.bufPrint(&def_buf, "define void @sub_{X:0>8}() {{", .{caseVa(0)});
    try testing.expect(std.mem.indexOf(u8, t, def_line) != null);
    std.debug.print("lift corpus: {d} recomp32 externs and declares match the header list\n", .{k});
}

test "interop: recomp_types.h compiles with the lifter's extern types (PE_RECOMP_RECOMP32_DIR)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the header compile check did not run\n", .{});
        return;
    };
    const dir = std.mem.span(dir_ptr);
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{dir});
    defer gpa.free(inc);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(tmp_path);
    const obj = try joinPath(gpa, tmp_path, "interop.o");
    defer gpa.free(obj);

    // Compile only: the header and the static assertions must hold for this exact header.
    const argv = [_][]const u8{ "zig", "cc", "-c", "-std=c11", inc, "test/lift/interop_check.c", "-o", obj };
    try runChecked(gpa, io, &argv);
    std.debug.print("lift corpus: interop_check.c compiled against {s}\n", .{dir});
}

// ---- Whole-program output (plan 06-01): `lift --all` on the two-function fixture ----

/// `add_11_ret` (the corpus case of that name) at 0x00401000, and `call_direct_add11` (the corpus case
/// of that name) at 0x00401010: a `call rel32` to the callee, then `add eax, 1; ret`. The caller is the
/// entry point, so analysis finds the callee through the call clue.
const whole_callee_va: u32 = 0x00401000;
const whole_entry_va: u32 = 0x00401010;
const whole_callee_bytes = [_]u8{ 0x83, 0xC0, 0x11, 0xC3 };
const whole_caller_bytes = callRel32Va(whole_entry_va, whole_callee_va) ++ [_]u8{ 0x83, 0xC0, 0x01, 0xC3 };

/// PE32 image of the two functions: `.text` at RVA 0x1000 (VA 0x00401000), the callee at its start and
/// the caller at 0x00401010, which is the entry point. No relocations. The caller frees the result.
fn buildWholeFixture(gpa: std.mem.Allocator) ![]u8 {
    var code: [0x20]u8 = @splat(0xCC);
    @memcpy(code[0..whole_callee_bytes.len], &whole_callee_bytes);
    @memcpy(code[0x10 .. 0x10 + whole_caller_bytes.len], &whole_caller_bytes);
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = ".text",
            .virtual_size = code.len,
            .virtual_address = 0x1000,
            .size_of_raw_data = code.len,
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x400 + code.len,
        .image_base = image_base,
        .entry_rva = 0x1010,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], &code);
    return bytes;
}

/// `buildWholeFixture` plus an empty `.reloc` block (page 0x1000, no entries), so the rebase accepts the
/// image: a rebase refuses an image with no relocation directory. The code holds no address to move.
fn buildWholeRelocFixture(gpa: std.mem.Allocator) ![]u8 {
    var dirs: [6]pe32.DataDirectory = undefined;
    @memset(&dirs, .{ .rva = 0, .size = 0 });
    dirs[5] = .{ .rva = 0x2000, .size = 8 };
    var code: [0x20]u8 = @splat(0xCC);
    @memcpy(code[0..whole_callee_bytes.len], &whole_callee_bytes);
    @memcpy(code[0x10 .. 0x10 + whole_caller_bytes.len], &whole_caller_bytes);
    const bytes = try pe32.build(gpa, .{
        .sections = &.{
            .{ .name = ".text", .virtual_size = code.len, .virtual_address = 0x1000, .size_of_raw_data = code.len, .pointer_to_raw_data = 0x400, .characteristics = 0x60000020 },
            .{ .name = ".reloc", .virtual_size = 8, .virtual_address = 0x2000, .size_of_raw_data = 8, .pointer_to_raw_data = 0x600, .characteristics = 0x42000040 },
        },
        .dirs = &dirs,
        .file_len = 0x608,
        .image_base = image_base,
        .entry_rva = 0x1010,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], &code);
    relocs.put32(bytes, 0x600, 0x1000); // block page RVA
    relocs.put32(bytes, 0x604, 8); // block size: the header only
    return bytes;
}

/// Write `image` as `in/game.exe` in `tmp`, then run `lift <exe> --all --base 0x00400000 --out <tmp>/out`.
/// The base is the image's own, so the output has no image.exe and the host loads the original bytes.
fn runWholeLift(gpa: std.mem.Allocator, io: std.Io, tmp: *testing.TmpDir, image: []const u8) !void {
    try tmp.dir.createDir(io, "in", .default_dir);
    try tmp.dir.createDir(io, "out", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const out_path = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var err_w = std.Io.Writer.Allocating.init(gpa);
    defer err_w.deinit();
    const args = [_][]const u8{ exe, "--all", "--base", "0x00400000", "--out", out_path };
    const rc = lift.runWith(io, gpa, &out_w.writer, &err_w.writer, &args);
    if (rc != 0) {
        std.debug.print("lift corpus: lift --all exited {d}:\n{s}", .{ rc, err_w.written() });
        return error.LiftFailed;
    }
}

fn parseHex32(s: []const u8) !u32 {
    return std.fmt.parseInt(u32, s, 16);
}

test "whole: dispatch sorted, unique, equal to the declared set" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);

    for ([_][]const u8{ "out/units/unit_0000.ll", "out/recomp_dispatch.c", "out/recomp_funcs.h", "out/manifest.txt" }) |name| {
        _ = try tmp.dir.statFile(io, name, .{});
    }
    const disp = try tmp.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(disp);
    const funcs = try tmp.dir.readFileAlloc(io, "out/recomp_funcs.h", gpa, .unlimited);
    defer gpa.free(funcs);

    // Table entries: `  { 0x<VA>u, sub_<VA> },`. The name must carry the same VA as the address.
    var table: std.ArrayList(u32) = .empty;
    defer table.deinit(gpa);
    var lines = std.mem.splitScalar(u8, disp, '\n');
    while (lines.next()) |raw| {
        const l = std.mem.trim(u8, raw, " ");
        if (!std.mem.startsWith(u8, l, "{ 0x")) continue;
        const end = std.mem.indexOfScalar(u8, l, 'u') orelse return error.MalformedDispatch;
        const hex = l[4..end];
        var want_buf: [32]u8 = undefined;
        const want = try std.fmt.bufPrint(&want_buf, "sub_{s} }},", .{hex});
        if (std.mem.indexOf(u8, l, want) == null) return error.DispatchNameMismatch;
        try table.append(gpa, try parseHex32(hex));
    }

    // Declarations: `void sub_<VA>(void);`, one per function, in the same order as the table.
    var declared: std.ArrayList(u32) = .empty;
    defer declared.deinit(gpa);
    var hlines = std.mem.splitScalar(u8, funcs, '\n');
    while (hlines.next()) |raw| {
        if (!std.mem.startsWith(u8, raw, "void sub_")) continue;
        const rest = raw["void sub_".len..];
        const close = std.mem.indexOf(u8, rest, "(void);") orelse return error.MalformedFuncs;
        try declared.append(gpa, try parseHex32(rest[0..close]));
    }

    try testing.expectEqualSlices(u32, &.{ whole_callee_va, whole_entry_va }, table.items);
    for (table.items[1..], 0..) |v, i| try testing.expect(v > table.items[i]);
    try testing.expectEqualSlices(u32, table.items, declared.items);
    try testing.expect(std.mem.indexOf(u8, disp, "const uint32_t recomp_dispatch_count = 2;\n") != null);
    try testing.expect(std.mem.indexOf(u8, disp, "const uint32_t recomp_entry_va = 0x00401010u;\n") != null);
    try testing.expect(std.mem.indexOf(u8, funcs, "extern const uint32_t recomp_entry_va;\n") != null);
}

/// A PE32 image whose `.text` holds `code` at RVA 0x1000 (VA 0x00401000), with the entry at its start.
/// The whole-program trap tests use it (plan 06-03). The caller frees the result.
pub fn buildTextImage(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
    const n: u32 = @intCast(code.len);
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = ".text",
            .virtual_size = n,
            .virtual_address = 0x1000,
            .size_of_raw_data = n,
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x400 + n,
        .image_base = image_base,
        .entry_rva = 0x1000,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], code);
    return bytes;
}

/// The unit text the whole-program run wrote in `tmp` (`out/units/unit_0000.ll`). The caller frees it.
fn readUnit(gpa: std.mem.Allocator, io: std.Io, tmp: *testing.TmpDir) ![]u8 {
    return tmp.dir.readFileAlloc(io, "out/units/unit_0000.ll", gpa, .unlimited);
}

test "whole: a refused instruction makes its function a fallback: a declare, no body, and the reason in fallback.txt" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 00 00 00 = mov eax, 0 at 0x00401000; F4 = hlt at 0x00401005 (refused); C3 = ret at 0x00401006.
    const image = try buildTextImage(gpa, &.{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0xF4, 0xC3 });
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);
    const unit = try readUnit(gpa, io, &tmp);
    defer gpa.free(unit);

    // The function is not lifted (plan 06-08b, D-18): its mov is not in the unit, and the unit has the declare.
    try testing.expect(std.mem.indexOf(u8, unit, "  ; 0x00401000 mov\n") == null);
    try testing.expect(std.mem.indexOf(u8, unit, "define void @sub_00401000()") == null);
    try testing.expect(std.mem.indexOf(u8, unit, "declare void @sub_00401000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "call void @pe_recomp_trap(i32 4198405") == null);
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fallback);
    try testing.expectEqualStrings("0x00401000 trap instruction (Phase 6)\n", fallback);
    // The entry kind guard is part of a lifted function, so a fallback has none and the unit has no guard.
    try testing.expect(std.mem.indexOf(u8, unit, "c\"entry flag kind\\00\"\n") == null);
    try testing.expect(std.mem.indexOf(u8, unit, "call void @llvm.trap()") == null);
}

test "whole: int n and int3 trap at the instruction and their function stays lifted" {
    const gpa = testing.allocator;
    const io = testing.io;
    // test eax, eax; je 0x00401006; int 0x21; int3 at 0x00401006.
    const image = try buildTextImage(gpa, &.{ 0x85, 0xC0, 0x74, 0x02, 0xCD, 0x21, 0xCC });
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);
    const unit = try readUnit(gpa, io, &tmp);
    defer gpa.free(unit);
    try testing.expect(std.mem.indexOf(u8, unit, "define void @sub_00401000()") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "call void @pe_recomp_trap(i32 4198404") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "call void @pe_recomp_trap(i32 4198406") != null);
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fallback);
    try testing.expectEqualStrings("", fallback);
    const refusals = try tmp.dir.readFileAlloc(io, "out/refusals.txt", gpa, .unlimited);
    defer gpa.free(refusals);
    try testing.expectEqualStrings("0x00401004 unit_0000.ll software interrupt\n0x00401006 unit_0000.ll software interrupt\n", refusals);
}

test "whole: each refusal row makes its function a fallback whose reason is the row's" {
    const gpa = testing.allocator;
    const io = testing.io;
    // Each row is one refused form placed after `mov eax, 0` (5 bytes), so the refused instruction is at
    // 0x00401005. The rows are the refuse.zig table test's rows (refuse.zig:126-180), plus the bt row of the
    // lift.zig function-mode test (not in that table: the dispatcher refuses it by name).
    const rows = [_]struct { bytes: []const u8, reason: []const u8 }{
        .{ .bytes = &.{0xCE}, .reason = "trap instruction (Phase 6)" },
        .{ .bytes = &.{0xF4}, .reason = "trap instruction (Phase 6)" },
        .{ .bytes = &.{0x0F, 0x0B}, .reason = "trap instruction (Phase 6)" },
        .{ .bytes = &.{0xEC}, .reason = "port I/O" },
        .{ .bytes = &.{0xEE}, .reason = "port I/O" },
        .{ .bytes = &.{0x6C}, .reason = "port I/O" },
        .{ .bytes = &.{0x6E}, .reason = "port I/O" },
        .{ .bytes = &.{0xFA}, .reason = "interrupt flag" },
        .{ .bytes = &.{0xFB}, .reason = "interrupt flag" },
        .{ .bytes = &.{0x37}, .reason = "BCD (not in Phase 4 set)" },
        .{ .bytes = &.{0xD4, 0x0A}, .reason = "BCD (not in Phase 4 set)" },
        .{ .bytes = &.{0x62, 0x00}, .reason = "system or segment instruction" },
        .{ .bytes = &.{0x63, 0xC8}, .reason = "system or segment instruction" },
        .{ .bytes = &.{0x0F, 0x00, 0x20}, .reason = "system or segment instruction" },
        .{ .bytes = &.{0x0F, 0x00, 0x00}, .reason = "system or segment instruction" },
        .{ .bytes = &.{0x0F, 0xB2, 0x00}, .reason = "system or segment instruction" },
        .{ .bytes = &.{0x8E, 0xE0}, .reason = "segment register move" },
        .{ .bytes = &.{0x8E, 0xE8}, .reason = "segment register move" },
        .{ .bytes = &.{0x9A, 0, 0, 0, 0, 0, 0}, .reason = "far control transfer" },
        .{ .bytes = &.{0xEA, 0, 0, 0, 0, 0, 0}, .reason = "far control transfer" },
        .{ .bytes = &.{0xCB}, .reason = "far control transfer" },
        .{ .bytes = &.{0xCF}, .reason = "far control transfer" },
        .{ .bytes = &.{0x0F, 0xA2}, .reason = "CPU identification or timing" },
        .{ .bytes = &.{0x0F, 0x31}, .reason = "CPU identification or timing" },
        .{ .bytes = &.{0xC8, 0x10, 0x00, 0x01}, .reason = "enter with nesting level above 0 (not lifted)" },
        .{ .bytes = &.{ 0xD9, 0xFA }, .reason = "x87 (Phase 5)" },
        .{ .bytes = &.{ 0xD9, 0xF1 }, .reason = "x87 (Phase 5)" },
        .{ .bytes = &.{0x0F, 0x58, 0xC1}, .reason = "SSE or MMX (later phase)" },
        .{ .bytes = &.{0xF0, 0x01, 0x08}, .reason = "lock prefix" },
        .{ .bytes = &.{0x67, 0x8B, 0x00}, .reason = "16-bit address size" },
        .{ .bytes = &.{0x64, 0xA4}, .reason = "fs segment on a string instruction" },
        .{ .bytes = &.{0x65, 0xA1, 0x00, 0x00, 0x00, 0x00}, .reason = "gs segment is not supported yet" },
        .{ .bytes = &.{0x36, 0x8B, 0x00}, .reason = "segment override ss is not supported yet" },
        .{ .bytes = &.{0xF3, 0xC3}, .reason = "rep prefix on a non-string instruction" },
        .{ .bytes = &.{0xF3, 0xF2, 0xA4}, .reason = "rep and repne prefixes together" },
        .{ .bytes = &.{0x0F, 0xA3, 0xC8}, .reason = "not in the Phase 4 instruction set" },
    };
    for (rows) |row| {
        var code: [16]u8 = @splat(0xC3);
        code[0..5].* = .{ 0xB8, 0x00, 0x00, 0x00, 0x00 };
        @memcpy(code[5 .. 5 + row.bytes.len], row.bytes);
        code[5 + row.bytes.len] = 0xC3;
        const image = try buildTextImage(gpa, code[0 .. 6 + row.bytes.len]);
        defer gpa.free(image);
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try runWholeLift(gpa, io, &tmp, image);
        const unit = try readUnit(gpa, io, &tmp);
        defer gpa.free(unit);

        // A refused instruction makes its function a fallback (plan 06-08b, D-18): the unit has the declare,
        // and fallback.txt has the row's reason for 0x00401000.
        if (std.mem.indexOf(u8, unit, "declare void @sub_00401000()\n") == null) {
            std.debug.print("whole refusal row {x}: no fallback declare\n", .{row.bytes});
            return error.TestExpectedFallback;
        }
        const fb = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
        defer gpa.free(fb);
        var want_buf: [160]u8 = undefined;
        const want = try std.fmt.bufPrint(&want_buf, "0x00401000 {s}\n", .{row.reason});
        if (!std.mem.eql(u8, fb, want)) {
            std.debug.print("whole refusal row {x}: fallback.txt is {s}, want {s}", .{ row.bytes, fb, want });
            return error.TestExpectedFallback;
        }
    }
}

/// Lifts the one function at 0x00401000 of a `buildTextImage` fixture and returns its module text.
fn liftTextFunction(gpa: std.mem.Allocator, image: []const u8) ![]u8 {
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);
    return liftModuleText(gpa, image, layout, 0x00401000);
}

/// The module text without its `; 0x...` instruction comments, which carry the instruction's own bytes
/// and mnemonic. Two forms that address the same memory differ only in those comments.
fn withoutInsnComments(gpa: std.mem.Allocator, text: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (std.mem.indexOf(u8, line, "; 0x") != null) continue;
        try out.appendSlice(gpa, line);
        try out.append(gpa, '\n');
    }
    return out.toOwnedSlice(gpa);
}

test "lift: a cs: memory operand lowers flat to the same address as the unprefixed form, with no CS base" {
    const gpa = testing.allocator;
    // mov eax, [0x00402010] at 0x00401000, once bare and once with the cs: prefix (2E).
    const plain = try buildTextImage(gpa, &.{ 0x8B, 0x05, 0x10, 0x20, 0x40, 0x00, 0xC3 });
    defer gpa.free(plain);
    const with_cs = try buildTextImage(gpa, &.{ 0x2E, 0x8B, 0x05, 0x10, 0x20, 0x40, 0x00, 0xC3 });
    defer gpa.free(with_cs);

    const plain_ll = try liftTextFunction(gpa, plain);
    defer gpa.free(plain_ll);
    const cs_ll = try liftTextFunction(gpa, with_cs);
    defer gpa.free(cs_ll);

    // The address is the guest VA: the same flat pointer, not an offset from a segment base.
    try testing.expect(std.mem.indexOf(u8, cs_ll, "getelementptr i8, ptr %mem") != null);
    // The lowered bodies are identical apart from the instruction comments.
    const plain_body = try withoutInsnComments(gpa, plain_ll);
    defer gpa.free(plain_body);
    const cs_body = try withoutInsnComments(gpa, cs_ll);
    defer gpa.free(cs_body);
    if (!std.mem.eql(u8, plain_body, cs_body)) {
        std.debug.print("lift corpus: cs: body differs from the plain form\n--- plain\n{s}--- cs\n{s}", .{ plain_body, cs_body });
        return error.CsBodyDiffers;
    }
    // Nothing references a CS base: the host defines none on Linux (plan 06-07 Task 1).
    try testing.expect(std.mem.indexOf(u8, cs_ll, "g_cs_base") == null);
    try testing.expect(std.mem.indexOf(u8, cs_ll, "CS_BASE") == null);
}

test "lift: ss: memory operand still refuses with reason_ss" {
    const gpa = testing.allocator;
    const image = try buildTextImage(gpa, &.{ 0x36, 0x8B, 0x05, 0x10, 0x20, 0x40, 0x00, 0xC3 });
    defer gpa.free(image);
    try testing.expectError(error.LiftRefused, liftTextFunction(gpa, image));
}

test "whole: an x87 instruction makes its function a fallback with the x87 reason" {
    const gpa = testing.allocator;
    const io = testing.io;
    // B8 00 00 00 00 = mov eax, 0 at 0x00401000; D9 FA = fsqrt at 0x00401005 (x87, refused); C3 = ret.
    // The function has a trap, so it is not lifted (plan 06-08b, D-18): the unit has only the declare.
    const image = try buildTextImage(gpa, &.{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0xD9, 0xFA, 0xC3 });
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);
    const unit = try readUnit(gpa, io, &tmp);
    defer gpa.free(unit);
    try testing.expect(std.mem.indexOf(u8, unit, "  ; 0x00401000 mov\n") == null);
    try testing.expect(std.mem.indexOf(u8, unit, "declare void @sub_00401000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "0x00401005 fsqrt") == null);
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fallback);
    try testing.expectEqualStrings("0x00401000 x87 (Phase 5)\n", fallback);
}

test "whole: a CFG refusal makes its function a fallback with the refusal's reason, and the module still builds" {
    const gpa = testing.allocator;
    const whole_mod = @import("whole.zig");
    // E8 00 00 00 00 at 0x00401000 calls 0x00401005. With only the entry as a start, the CFG refuses the
    // call (CallTarget) at its own VA. That trap makes the function a fallback (plan 06-08b, D-18): its unit
    // holds a declare, its body is dropped, and its trap is not in refusals.
    const image = try buildTextImage(gpa, &.{ 0xE8, 0x00, 0x00, 0x00, 0x00, 0xC3 });
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var traps: std.ArrayList(whole_mod.Trap) = .empty;
    defer traps.deinit(gpa);
    var fallbacks: std.ArrayList(whole_mod.Fallback) = .empty;
    defer fallbacks.deinit(gpa);
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const vas = [_]u32{0x00401000};
    const starts = [_]u32{0x00401000};
    try testing.expect(lift.emitModuleWhole(gpa, &w, image, layout, &vas, &starts, &.{}, 0, &.{}, false, &.{}, &traps, &fallbacks, &errw.writer));
    try testing.expectEqual(@as(usize, 0), traps.items.len);
    try testing.expectEqual(@as(usize, 1), fallbacks.items.len);
    try testing.expectEqual(@as(u32, 0x00401000), fallbacks.items[0].va);
    try testing.expectEqualStrings("direct call to a non-function-start", fallbacks.items[0].reason);
    try testing.expect(std.mem.indexOf(u8, w.text(), "declare void @sub_00401000()\n") != null);
    try testing.expect(std.mem.indexOf(u8, w.text(), "define ") == null);
    try testing.expect(std.mem.indexOf(u8, w.text(), "call void @pe_recomp_trap") == null);
    try testing.expectEqualStrings("", errw.written());
}

test "whole: functions with traps are fallbacks: fallback.txt lists each with its first reason, and the manifest counts them" {
    const gpa = testing.allocator;
    const io = testing.io;
    // Two refused instructions in two functions. The entry calls 0x00401010 and 0x00401020.
    // 0x00401010: F4 = hlt (refused), C3. 0x00401020: B8 00 00 00 00 = mov eax, 0; EC = in al, dx (refused); C3.
    var code: [0x28]u8 = @splat(0xCC);
    code[0..5].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00 };
    code[5..10].* = .{ 0xE8, 0x16, 0x00, 0x00, 0x00 };
    code[10] = 0xC3;
    code[0x10..0x12].* = .{ 0xF4, 0xC3 };
    code[0x20..0x27].* = .{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0xEC, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);

    // Both trapped functions are fallbacks (plan 06-08b, D-18). The 0x00401025 `in` is the trap in 0x00401020.
    // refusals.txt covers lifted functions only, so it is empty.
    const refusals = try tmp.dir.readFileAlloc(io, "out/refusals.txt", gpa, .unlimited);
    defer gpa.free(refusals);
    try testing.expectEqualStrings("", refusals);
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fallback);
    try testing.expectEqualStrings(
        "0x00401010 trap instruction (Phase 6)\n0x00401020 port I/O\n",
        fallback,
    );
    const manifest_text = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(manifest_text);
    try testing.expect(std.mem.indexOf(u8, manifest_text, "units=1\ntraps=0\nfallback=2\ndispatch=recomp_dispatch.c\n") != null);
    const unit = try readUnit(gpa, io, &tmp);
    defer gpa.free(unit);
    try testing.expect(std.mem.indexOf(u8, unit, "declare void @sub_00401010()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "declare void @sub_00401020()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "define void @sub_00401010()") == null);
    try testing.expect(std.mem.indexOf(u8, unit, "call void @pe_recomp_trap(i32 4198416") == null);
}

/// The text of one `define` block: from `header` to the closing `}` line, inclusive. Null when absent.
fn defineBlock(unit: []const u8, header: []const u8) ?[]const u8 {
    const start = std.mem.indexOf(u8, unit, header) orelse return null;
    const rel_end = std.mem.indexOf(u8, unit[start..], "\n}\n") orelse return null;
    return unit[start .. start + rel_end + 3];
}

test "whole: a fallback beside a clean function leaves the clean define byte-identical; the fallback is in the dispatch and fallback.txt (plan 06-08b)" {
    const gpa = testing.allocator;
    const io = testing.io;
    // Run A: the entry calls 0x00401010 (add eax, 17; ret). Run B adds 0x00401020 (fsqrt; ret, x87) to the
    // entry's calls. The entry is not compared: only the clean function's define block is.
    var code_a: [0x20]u8 = @splat(0xCC);
    code_a[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code_a[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    var code_b: [0x30]u8 = @splat(0xCC);
    code_b[0..11].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xE8, 0x16, 0x00, 0x00, 0x00, 0xC3 };
    code_b[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    code_b[0x20..0x23].* = .{ 0xD9, 0xFA, 0xC3 };
    const image_a = try buildTextImage(gpa, &code_a);
    defer gpa.free(image_a);
    const image_b = try buildTextImage(gpa, &code_b);
    defer gpa.free(image_b);
    var tmp_a = testing.tmpDir(.{});
    defer tmp_a.cleanup();
    var tmp_b = testing.tmpDir(.{});
    defer tmp_b.cleanup();
    try runWholeLift(gpa, io, &tmp_a, image_a);
    try runWholeLift(gpa, io, &tmp_b, image_b);

    const unit_a = try readUnit(gpa, io, &tmp_a);
    defer gpa.free(unit_a);
    const unit_b = try readUnit(gpa, io, &tmp_b);
    defer gpa.free(unit_b);
    const header = "define void @sub_00401010() {\n";
    const clean_a = defineBlock(unit_a, header) orelse return error.TestExpectedDefine;
    const clean_b = defineBlock(unit_b, header) orelse return error.TestExpectedDefine;
    try testing.expectEqualStrings(clean_a, clean_b);

    // The x87 function is a declare in its unit, still in the dispatch table, and listed in fallback.txt.
    try testing.expect(std.mem.indexOf(u8, unit_b, "declare void @sub_00401020()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit_b, "define void @sub_00401020()") == null);
    const disp = try tmp_b.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(disp);
    try testing.expect(std.mem.indexOf(u8, disp, "{ 0x00401020u, sub_00401020 },\n") != null);
    const fb_b = try tmp_b.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fb_b);
    try testing.expectEqualStrings("0x00401020 x87 (Phase 5)\n", fb_b);
    const man_b = try tmp_b.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man_b);
    try testing.expect(std.mem.indexOf(u8, man_b, "traps=0\nfallback=1\n") != null);

    // Run A has no fallback: an empty fallback.txt and fallback=0.
    const fb_a = try tmp_a.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fb_a);
    try testing.expectEqualStrings("", fb_a);
    const man_a = try tmp_a.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man_a);
    try testing.expect(std.mem.indexOf(u8, man_a, "traps=0\nfallback=0\n") != null);
}

test "whole: [fallback] functions forces a clean function into fallback with the config reason" {
    const gpa = testing.allocator;
    const io = testing.io;
    var code: [0x20]u8 = @splat(0xCC);
    code[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, "[fallback]\nfunctions = [0x00401010]\n", "out"));

    const unit = try readUnit(gpa, io, &tmp);
    defer gpa.free(unit);
    try testing.expect(std.mem.indexOf(u8, unit, "declare void @sub_00401010()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "define void @sub_00401010()") == null);
    const fb = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fb);
    try testing.expectEqualStrings("0x00401010 config [fallback] functions\n", fb);
    const man = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(man);
    try testing.expect(std.mem.indexOf(u8, man, "traps=0\nfallback=1\n") != null);
}

test "whole: a [fallback] VA that is not a function start fails with the key named" {
    const gpa = testing.allocator;
    const io = testing.io;
    var code: [0x20]u8 = @splat(0xCC);
    code[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.createDirPath(io, "out");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[fallback]\nfunctions = [0x00401030]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const cfg_path = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg_path);
    const out_path = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var err_w = std.Io.Writer.Allocating.init(gpa);
    defer err_w.deinit();
    const args = [_][]const u8{ exe, "--all", "--base", "0x00400000", "--config", cfg_path, "--out", out_path };
    try testing.expectEqual(@as(u8, 1), lift.runWith(io, gpa, &out_w.writer, &err_w.writer, &args));
    try testing.expect(std.mem.indexOf(u8, err_w.written(), "fallback.functions: 0x00401030 is not a function start found by analyze") != null);
}

/// The value of `key=` in a kind_check line (the text up to the next space), or null when absent.
fn checkField(line: []const u8, key: []const u8) ?[]const u8 {
    const at = std.mem.indexOf(u8, line, key) orelse return null;
    const start = at + key.len;
    const end = std.mem.indexOfScalarPos(u8, line, start, ' ') orelse line.len;
    return line[start..end];
}

/// True for a REF line that is one of the divergences the header's own model forces (see the test below).
fn isKnownDivergence(line: []const u8) bool {
    const kind = checkField(line, "kind=") orelse return false;
    const cc = std.fmt.parseInt(u32, checkField(line, "cc=") orelse return false, 10) catch return false;
    const cf = checkField(line, "cf=") orelse return false;
    const a = checkField(line, "a=") orelse return false;
    if (std.mem.eql(u8, kind, "3")) {
        // FK_TEST with carry 1 is a shift (its carry-out). recomp_cond forces CF to 0; the port keeps the carry,
        // as recomp_eflags does, and the native shift agrees with the port. Codes A, AE, B and BE read CF.
        return std.mem.eql(u8, cf, "1") and (cc == 8 or cc == 9 or cc == 10 or cc == 11);
    }
    if (std.mem.eql(u8, kind, "5")) {
        // FK_FCOM: the table gives S, NS, O and NO false (no flag state does that: NS is not S, NO is not O), and
        // for unordered it gives LE and GE false, which no flag word can state (ZF forces LE, and GE is not L).
        if (cc == 2 or cc == 3 or cc == 12 or cc == 13) return true;
        return std.mem.eql(u8, a, "00000002") and (cc == 5 or cc == 7);
    }
    return false;
}

test "entry guard: pe_recomp_entry_word agrees with the native CPU flags; the header's divergences are the listed ones (plan 06-08b)" {
    const gpa = testing.allocator;
    const io = testing.io;
    // The reference is recomp_cond_cf in the pinned header, so the test needs the header tree.
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the entry guard kind check did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const bin = try joinPath(gpa, dir_path, "kind_check");
    defer gpa.free(bin);
    const cc_argv = [_][]const u8{
        "zig", "cc", "-std=c11", "-mno-red-zone", "-D_GNU_SOURCE", "-O1", inc, "test/lift/kind_check.c", "runtime/pe_recomp_rt.c", "-o", bin,
    };
    try runChecked(gpa, io, &cc_argv);
    const run_argv = [_][]const u8{bin};
    const term = try runWithFiles(io, tmp.dir, &run_argv, null, "kind.out", "kind.err");
    switch (term) {
        .exited => |code| try testing.expectEqual(@as(u8, 0), code),
        else => return error.KindCheckFailed,
    }
    const out = try tmp.dir.readFileAlloc(io, "kind.out", gpa, .unlimited);
    defer gpa.free(out);
    try testing.expect(std.mem.indexOf(u8, out, "kind_check: ") != null);

    var native: usize = 0;
    var divergences: usize = 0;
    var lines = std.mem.splitScalar(u8, out, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "NATIVE ")) {
            native += 1;
            std.debug.print("lift corpus: {s}\n", .{line});
        } else if (std.mem.startsWith(u8, line, "REF ")) {
            divergences += 1;
            if (!isKnownDivergence(line)) {
                std.debug.print("lift corpus: unexpected divergence from the header: {s}\n", .{line});
                return error.UnexpectedDivergence;
            }
        }
    }
    if (native != 0) return error.NativeMismatch;
    // The known set is 66 lines in the grid this file builds (56 TEST carry-1 codes, 10 FCOM codes).
    try testing.expectEqual(@as(usize, 66), divergences);
}

test "entry guard: lifted setcc functions read each condition from the entry word for kinds 1 to 8 and the narrow kinds, as the C port does; kinds 0 and 9 trap (plan 06-08b)" {
    const gpa = testing.allocator;
    const io = testing.io;
    // The dispatch table includes recomp_types.h, so the test needs the pinned header tree.
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the lifted entry-kind check did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);

    // Sixteen functions, one per x86 condition code: setcc al; movzx eax, al; ret. Each is 7 bytes, 0x10 apart.
    var setcc_code: [0x100]u8 = @splat(0xCC);
    for (0..16) |i| {
        setcc_code[i * 0x10 ..][0..7].* = .{ 0x0F, 0x90 + @as(u8, @intCast(i)), 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 };
    }
    const image = try buildCodeFixture(gpa, &setcc_code);
    defer gpa.free(image);
    var cfg: std.Io.Writer.Allocating = .init(gpa);
    defer cfg.deinit();
    try cfg.writer.writeAll("[seeds]\nfunctions = [");
    for (0..16) |i| try cfg.writer.print("{s}0x{x:0>8}", .{ if (i == 0) "" else ", ", 0x00401000 + i * 0x10 });
    try cfg.writer.writeAll("]\n");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, cfg.written(), "out"));

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const out_dir = try joinPath(gpa, dir_path, "out");
    defer gpa.free(out_dir);
    const unit_ll = try joinPath(gpa, out_dir, "units/unit_0000.ll");
    defer gpa.free(unit_ll);
    const disp_c = try joinPath(gpa, out_dir, "recomp_dispatch.c");
    defer gpa.free(disp_c);
    const unit_o = try joinPath(gpa, dir_path, "unit_0000.o");
    defer gpa.free(unit_o);
    const disp_o = try joinPath(gpa, dir_path, "dispatch.o");
    defer gpa.free(disp_o);
    const host_bin = try joinPath(gpa, dir_path, "whole_host");
    defer gpa.free(host_bin);
    const port_bin = try joinPath(gpa, dir_path, "kind_port");
    defer gpa.free(port_bin);
    const image_path = try joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "image.exe", .data = image });
    const cc_unit = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", unit_ll, "-o", unit_o };
    try runChecked(gpa, io, &cc_unit);
    const cc_disp = [_][]const u8{ "zig", "cc", "-c", "-std=c11", inc, disp_c, "-o", disp_o };
    try runChecked(gpa, io, &cc_disp);
    const cc_host = [_][]const u8{
        "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1", "test/lift/whole_host.c", "runtime/pe_recomp_rt.c", disp_o, unit_o, "-o", host_bin,
    };
    try runChecked(gpa, io, &cc_host);
    const cc_port = [_][]const u8{ "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1", "test/lift/kind_port.c", "runtime/pe_recomp_rt.c", "-o", port_bin };
    try runChecked(gpa, io, &cc_port);

    // Every kind the guard accepts (1 to 8, and the narrow CMP and ADD), over tuples that include the carry and the
    // sign and overflow edges, for each of the 16 conditions. Each vector calls the function for one condition.
    const kinds = [_]u32{ 1, 2, 3, 4, 5, 6, 7, 8, 0x1801, 0x1802 };
    const tuples = [_][3]u32{
        .{ 0, 0, 0 },          .{ 1, 2, 0 },          .{ 2, 1, 1 },           .{ 5, 5, 0 },
        .{ 0x10, 0x20, 1 },    .{ 0x55, 0xAA, 0 },    .{ 0x7F, 0x80, 1 },      .{ 0x80000000, 1, 0 },
        .{ 0xFFFFFFFF, 1, 1 }, .{ 0x7FFFFFFF, 0x80000000, 1 }, .{ 0xFFFFFFFF, 0, 0 }, .{ 2, 0, 0 },
        .{ 1, 0, 0 },          .{ 0xFFFFFF00, 0x100, 1 }, .{ 0xFFFFFFFE, 0xFFFFFFFF, 0 }, .{ 0xFF, 0xFF, 1 },
        .{ 0x12000000, 0x34000000, 0 }, .{ 0x12000000, 0x34000000, 1 },
    };
    var vec: std.Io.Writer.Allocating = .init(gpa);
    defer vec.deinit();
    var n_vec: usize = 0;
    for (kinds) |kind| {
        for (tuples) |t| {
            for (0..16) |cc| {
                // 10 fields as whole_host reads them (VA, mask, eflags, eax..ebp), then kind a b cf.
                try vec.writer.print("{x:0>8} ffffffff 0 0 0 0 0 0 0 0 {x} {x} {x} {x}\n", .{ 0x00401000 + cc * 0x10, kind, t[0], t[1], t[2] });
                n_vec += 1;
            }
        }
    }
    try tmp.dir.writeFile(io, .{ .sub_path = "vectors.txt", .data = vec.written() });

    const host_argv = [_][]const u8{ host_bin, image_path };
    const host_term = try runWithFiles(io, tmp.dir, &host_argv, "vectors.txt", "lifted.out", "lifted.err");
    switch (host_term) {
        .exited => |code| try testing.expectEqual(@as(u8, 0), code),
        else => return error.LiftedHostFailed,
    }
    const port_argv = [_][]const u8{port_bin};
    const port_term = try runWithFiles(io, tmp.dir, &port_argv, "vectors.txt", "port.out", "port.err");
    switch (port_term) {
        .exited => |code| try testing.expectEqual(@as(u8, 0), code),
        else => return error.PortFailed,
    }
    const lifted = try tmp.dir.readFileAlloc(io, "lifted.out", gpa, .unlimited);
    defer gpa.free(lifted);
    const port = try tmp.dir.readFileAlloc(io, "port.out", gpa, .unlimited);
    defer gpa.free(port);
    var lit = std.mem.splitScalar(u8, lifted, '\n');
    var pit = std.mem.splitScalar(u8, port, '\n');
    for (0..n_vec) |_| {
        const l_line = lit.next() orelse return error.MissingLine;
        const p_line = pit.next() orelse return error.MissingLine;
        var toks = std.mem.tokenizeScalar(u8, l_line, ' ');
        const eax = toks.next() orelse return error.MissingLine;
        if (!std.mem.eql(u8, eax, p_line)) {
            std.debug.print("lift corpus: lifted condition {s}, port {s}, for the line: {s}\n", .{ eax, p_line, l_line });
            return error.LiftedEntryMismatch;
        }
    }

    // Kinds 0 and 9 are not entry kinds: the guard traps them with the kind word as the value (exit 4).
    for ([_]u32{ 0, 9 }) |bad_kind| {
        var one: std.Io.Writer.Allocating = .init(gpa);
        defer one.deinit();
        try one.writer.print("00401000 ffffffff 0 0 0 0 0 0 0 0 {x} 0 0 0\n", .{bad_kind});
        try tmp.dir.writeFile(io, .{ .sub_path = "bad.txt", .data = one.written() });
        const bad_term = try runWithFiles(io, tmp.dir, &host_argv, "bad.txt", "bad.out", "bad.err");
        switch (bad_term) {
            .exited => |code| try testing.expectEqual(@as(u8, 4), code),
            else => return error.BadKindDidNotTrap,
        }
        const bad_out = try tmp.dir.readFileAlloc(io, "bad.out", gpa, .unlimited);
        defer gpa.free(bad_out);
        var want_buf: [64]u8 = undefined;
        const want = try std.fmt.bufPrint(&want_buf, "trap 0x{x:0>8} entry flag kind\n", .{bad_kind});
        try testing.expectEqualStrings(want, bad_out);
    }
}

test "whole: a fallback entry is a declare the game defines: the host calls the game's body through the dispatch table" {
    const gpa = testing.allocator;
    const io = testing.io;
    // The link needs recomp_types.h (dispatch.c includes it), so the test needs the pinned header tree.
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the fallback link run did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    // B8 00 00 00 00 = mov eax, 0; F4 = hlt at 0x00401005 (refused); C3 = ret. The hlt makes 0x00401000 a
    // fallback (plan 06-08b, D-18): the unit has only a declare, so the game's body below is what runs.
    const image = try buildTextImage(gpa, &.{ 0xB8, 0x00, 0x00, 0x00, 0x00, 0xF4, 0xC3 });
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const out_dir = try joinPath(gpa, dir_path, "out");
    defer gpa.free(out_dir);
    const unit_ll = try joinPath(gpa, out_dir, "units/unit_0000.ll");
    defer gpa.free(unit_ll);
    const disp_c = try joinPath(gpa, out_dir, "recomp_dispatch.c");
    defer gpa.free(disp_c);
    const unit_o = try joinPath(gpa, dir_path, "unit_0000.o");
    defer gpa.free(unit_o);
    const disp_o = try joinPath(gpa, dir_path, "dispatch.o");
    defer gpa.free(disp_o);
    const host_bin = try joinPath(gpa, dir_path, "whole_host");
    defer gpa.free(host_bin);
    // The game's body for the fallback entry, written as the game would supply it: eax = 0x1234, then the
    // recomp32 ret (it pops the return address that the host pushed, so esp ends where it started).
    const body_c = try joinPath(gpa, dir_path, "game_body.c");
    defer gpa.free(body_c);
    const body_o = try joinPath(gpa, dir_path, "game_body.o");
    defer gpa.free(body_o);
    try tmp.dir.writeFile(io, .{
        .sub_path = "game_body.c",
        .data = "#include <stdint.h>\nextern uint32_t g_eax, g_esp;\nvoid sub_00401000(void) { g_eax = 0x1234u; g_esp += 4; }\n",
    });
    const cc_unit = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", unit_ll, "-o", unit_o };
    try runChecked(gpa, io, &cc_unit);
    const cc_disp = [_][]const u8{ "zig", "cc", "-c", "-std=c11", inc, disp_c, "-o", disp_o };
    try runChecked(gpa, io, &cc_disp);
    const cc_body = [_][]const u8{ "zig", "cc", "-c", "-std=c11", body_c, "-o", body_o };
    try runChecked(gpa, io, &cc_body);
    const cc_host = [_][]const u8{
        "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1", "test/lift/whole_host.c", "runtime/pe_recomp_rt.c", disp_o, unit_o, body_o, "-o", host_bin,
    };
    try runChecked(gpa, io, &cc_host);

    const image_path = try joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "image.exe", .data = image });
    // One vector: the entry with its arguments. The dispatch table names the game's body, which sets eax.
    const ran = try runTool(gpa, io, tmp.dir, host_bin, image_path, "00401000 ffffffff 0 0 0 0 0 0 0 0\n", "fallback");
    defer ran.deinit(gpa);
    try testing.expect(ran.exited_ok);
    try testing.expect(ran.signal == null);
    try testing.expectEqualStrings("4660 0 0 0 0 0 0 0 0\n", ran.out);
}

test "whole: fixture output links and agrees with the native oracle" {
    const gpa = testing.allocator;
    const io = testing.io;
    // The link needs recomp_types.h (dispatch.c includes it), so the test needs the pinned header tree.
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the whole-program link check did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);

    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const out_dir = try joinPath(gpa, dir_path, "out");
    defer gpa.free(out_dir);
    const unit_ll = try joinPath(gpa, out_dir, "units/unit_0000.ll");
    defer gpa.free(unit_ll);
    const disp_c = try joinPath(gpa, out_dir, "recomp_dispatch.c");
    defer gpa.free(disp_c);
    const unit_o = try joinPath(gpa, dir_path, "unit_0000.o");
    defer gpa.free(unit_o);
    const disp_o = try joinPath(gpa, dir_path, "dispatch.o");
    defer gpa.free(disp_o);
    const host_bin = try joinPath(gpa, dir_path, "whole_host");
    defer gpa.free(host_bin);

    // Each unit with zig cc -c, the dispatch with the header's include path, then the host link.
    const cc_unit = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", unit_ll, "-o", unit_o };
    try runChecked(gpa, io, &cc_unit);
    const cc_disp = [_][]const u8{ "zig", "cc", "-c", "-std=c11", inc, disp_c, "-o", disp_o };
    try runChecked(gpa, io, &cc_disp);
    const cc_host = [_][]const u8{
        "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1", "test/lift/whole_host.c", "runtime/pe_recomp_rt.c", disp_o, unit_o, "-o", host_bin,
    };
    try runChecked(gpa, io, &cc_host);

    // The same input through the native oracle and the lifted host: one vector set for the entry.
    const image_path = try joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);
    try tmp.dir.writeFile(io, .{ .sub_path = "image.exe", .data = image });
    const oracle_bin = try buildOracle(gpa, io, dir_path);
    defer gpa.free(oracle_bin);
    const vectors = try vectorText(gpa, whole_entry_va, mask_arith, null);
    defer gpa.free(vectors);
    var native = try runTool(gpa, io, tmp.dir, oracle_bin, image_path, vectors, "native");
    defer native.deinit(gpa);
    var lifted = try runTool(gpa, io, tmp.dir, host_bin, image_path, vectors, "whole");
    defer lifted.deinit(gpa);
    try requireAgree("whole: entry 0x00401010", lifted, native);
    std.debug.print("lift corpus: whole-program fixture links; entry agrees with the native oracle on {d} vectors\n", .{vectors_per_case});
}

// ---- Interop fixtures (plan 06-02): one function run through test/lift/harness.c ----
// The native CPU cannot run these: an import VA (0x7F......) is not mapped, and a miss calls a data
// address. Each test states its expected result instead of comparing with the oracle.

const interop_entry_va: u32 = 0x00401000;

/// PE32 image with one function at the entry VA: `code` at its start (at most 0x20 bytes), int3 after.
/// The caller frees the result.
fn buildInteropFixture(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
    std.debug.assert(code.len <= 0x20);
    var text: [0x20]u8 = @splat(0xCC);
    @memcpy(text[0..code.len], code);
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = ".text",
            .virtual_size = text.len,
            .virtual_address = 0x1000,
            .size_of_raw_data = text.len,
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x400 + text.len,
        .image_base = image_base,
        .entry_rva = 0x1000,
    });
    @memcpy(bytes[0x400 .. 0x400 + text.len], &text);
    return bytes;
}

/// One harness run: its stdout, the lifted module text, and its exit status. The caller frees both.
const InteropRun = struct { stdout: []u8, ll: []u8, code: u8 };

/// Lift the function at the entry VA alone, compile it with harness.c and the dispatch, and run it on
/// one vector (every register zero, eflags 0x202). `continue_mode` sets PE_RECOMP_HARNESS_CONTINUE for
/// the run. The child's environment is replaced, so the variable is set only when asked for.
fn runInterop(gpa: std.mem.Allocator, io: std.Io, image: []const u8, continue_mode: bool) !InteropRun {
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);
    const vas = [_]u32{interop_entry_va};
    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var lift_err = std.Io.Writer.Allocating.init(gpa);
    defer lift_err.deinit();
    if (!lift.emitModule(gpa, &w, image, layout, &vas, &vas, &.{}, &lift_err.writer)) {
        std.debug.print("lift corpus: lift refused: {s}", .{lift_err.written()});
        return error.LiftRefused;
    }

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
    var vec_buf: [64]u8 = undefined;
    const vec = try std.fmt.bufPrint(&vec_buf, "{x} {x} 202 0 0 0 0 0 0 0\n", .{ interop_entry_va, mask_arith });
    try tmp.dir.writeFile(io, .{ .sub_path = "vectors.txt", .data = vec });

    const ll = try joinPath(gpa, dir_path, "module.ll");
    defer gpa.free(ll);
    const module_o = try joinPath(gpa, dir_path, "module.o");
    defer gpa.free(module_o);
    const dispatch_c = try joinPath(gpa, dir_path, "dispatch.c");
    defer gpa.free(dispatch_c);
    const harness_bin = try joinPath(gpa, dir_path, "harness");
    defer gpa.free(harness_bin);
    const image_path = try joinPath(gpa, dir_path, "image.exe");
    defer gpa.free(image_path);
    const cc_module = [_][]const u8{ "zig", "cc", "-c", "-O2", "-Wno-override-module", ll, "-o", module_o };
    try runChecked(gpa, io, &cc_module);
    const cc_harness = [_][]const u8{
        "zig", "cc", "-std=c11", "-D_GNU_SOURCE", "-O1",
        "test/lift/harness.c", "runtime/pe_recomp_rt.c", dispatch_c, module_o, "-o", harness_bin,
    };
    try runChecked(gpa, io, &cc_harness);

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    if (continue_mode) try env.put("PE_RECOMP_HARNESS_CONTINUE", "1");
    const argv = [_][]const u8{ harness_bin, image_path };
    const term = try runWithFilesEnv(io, tmp.dir, &argv, "vectors.txt", "run.out", "run.err", &env);
    const out = try tmp.dir.readFileAlloc(io, "run.out", gpa, .unlimited);
    errdefer gpa.free(out);
    const ll_text = try gpa.dupe(u8, w.text());
    errdefer gpa.free(ll_text);
    const code: u8 = switch (term) {
        .exited => |c| c,
        else => return error.UnexpectedTermination,
    };
    return .{ .stdout = out, .ll = ll_text, .code = code };
}

/// PE32 image whose `.text` is `code` at RVA 0x1000 (VA 0x00401000), entry at 0x00401000, no relocations.
/// The caller frees the result.
pub fn buildCodeFixture(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = ".text",
            .virtual_size = @intCast(code.len),
            .virtual_address = 0x1000,
            .size_of_raw_data = @intCast(code.len),
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x400 + code.len,
        .image_base = image_base,
        .entry_rva = 0x1000,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], code);
    return bytes;
}

/// Write `image` as in/game.exe and `cfg_text` as in/lift.toml under `tmp`, then run
/// `lift <exe> --all --base 0x00400000 --config <cfg> --out <tmp>/<out_name>`. Returns the exit code.
pub fn runAllConfigured(gpa: std.mem.Allocator, io: std.Io, tmp: *testing.TmpDir, image: []const u8, cfg_text: []const u8, out_name: []const u8) !u8 {
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.createDirPath(io, out_name);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = cfg_text });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg);
    const out_path = try tmp.dir.realPathFileAlloc(io, out_name, gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var err_w = std.Io.Writer.Allocating.init(gpa);
    defer err_w.deinit();
    const args = [_][]const u8{ exe, "--all", "--base", "0x00400000", "--config", cfg, "--out", out_path };
    const rc = lift.runWith(io, gpa, &out_w.writer, &err_w.writer, &args);
    if (rc != 0) std.debug.print("lift corpus: lift --all exited {d}:\n{s}", .{ rc, err_w.written() });
    return rc;
}

test "whole: four starts, one whose first jump leaves the code: four functions, and that one is a fallback" {
    const gpa = testing.allocator;
    const io = testing.io;
    // 0x401000 ret; 0x401010 jmp rel32 to 0x00600000, outside the code (a CFG refusal at the jump, which is
    // the function's first instruction); 0x401020 and 0x401030 ret. The starts come from the config seeds.
    var code: [0x40]u8 = @splat(0xCC);
    code[0x00] = 0xC3;
    code[0x10..0x15].* = .{ 0xE9, 0xEB, 0xFE, 0x1F, 0x00 };
    code[0x20] = 0xC3;
    code[0x30] = 0xC3;
    const image = try buildCodeFixture(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cfg = "[seeds]\nfunctions = [0x00401010, 0x00401020, 0x00401030]\n";
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, cfg, "out"));

    const disp = try tmp.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(disp);
    try testing.expect(std.mem.indexOf(u8, disp, "{ 0x00401000u, sub_00401000 },\n  { 0x00401010u, sub_00401010 },\n  { 0x00401020u, sub_00401020 },\n  { 0x00401030u, sub_00401030 },\n") != null);
    try testing.expect(std.mem.indexOf(u8, disp, "const uint32_t recomp_dispatch_count = 4;\n") != null);

    const unit = try tmp.dir.readFileAlloc(io, "out/units/unit_0000.ll", gpa, .unlimited);
    defer gpa.free(unit);
    // The jump's trap makes 0x00401010 a fallback (plan 06-08b, D-18): a declare, no body, and no trap call.
    try testing.expect(std.mem.indexOf(u8, unit, "declare void @sub_00401010()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit, "define void @sub_00401010() {\n") == null);
    try testing.expect(std.mem.indexOf(u8, unit, "call void @pe_recomp_trap(i32 4198416") == null);

    const refusals = try tmp.dir.readFileAlloc(io, "out/refusals.txt", gpa, .unlimited);
    defer gpa.free(refusals);
    try testing.expectEqualStrings("", refusals);
    const fallback = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(fallback);
    try testing.expectEqualStrings("0x00401010 jump target outside the code section\n", fallback);

    // The same input and config: analyze reports the same four starts (criterion 1's count and VAs).
    const analyze_mod = @import("../analyze.zig");
    const in_exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(in_exe);
    const in_cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(in_cfg);
    var a_out = std.Io.Writer.Allocating.init(gpa);
    defer a_out.deinit();
    var a_err = std.Io.Writer.Allocating.init(gpa);
    defer a_err.deinit();
    const a_args = [_][]const u8{ in_exe, "--config", in_cfg };
    try testing.expectEqual(@as(u8, 0), analyze_mod.runWith(io, gpa, &a_out.writer, &a_err.writer, &a_args));
    const a_text = a_out.written();
    try testing.expect(std.mem.indexOf(u8, a_text, "functions=4\n") != null);
    for ([_][]const u8{ "0x00401000 ", "0x00401010 ", "0x00401020 ", "0x00401030 " }) |va| {
        try testing.expect(std.mem.indexOf(u8, a_text, va) != null);
    }
}

test "whole: 401 starts give units of 400 and 1, a cross-unit call is declared, and two runs are byte-identical" {
    const gpa = testing.allocator;
    const io = testing.io;
    // 0x401000 is `call 0x00401194`, a callee in the second unit; the other 400 functions are one-byte `ret`s
    // at 0x00401005..0x00401194, each a start from the config seeds. 401 starts in all.
    var code: [0x195]u8 = @splat(0xC3);
    code[0] = 0xE8;
    code[1..5].* = .{ 0x8F, 0x01, 0x00, 0x00 }; // rel32 = 0x00401194 - 0x00401005
    const image = try buildCodeFixture(gpa, &code);
    defer gpa.free(image);

    var cfg_w = std.Io.Writer.Allocating.init(gpa);
    defer cfg_w.deinit();
    try cfg_w.writer.writeAll("[seeds]\nfunctions = [");
    var va: u32 = 0x00401005;
    while (va <= 0x00401194) : (va += 1) {
        if (va != 0x00401005) try cfg_w.writer.writeAll(", ");
        try cfg_w.writer.print("0x{x:0>8}", .{va});
    }
    try cfg_w.writer.writeAll("]\n");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, cfg_w.written(), "out1"));
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, cfg_w.written(), "out2"));

    const unit_a = try tmp.dir.readFileAlloc(io, "out1/units/unit_0000.ll", gpa, .unlimited);
    defer gpa.free(unit_a);
    const unit_b = try tmp.dir.readFileAlloc(io, "out1/units/unit_0001.ll", gpa, .unlimited);
    defer gpa.free(unit_b);
    try testing.expectEqual(@as(usize, 400), std.mem.count(u8, unit_a, "define void @sub_"));
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, unit_b, "define void @sub_"));
    try testing.expect(std.mem.indexOf(u8, unit_b, "define void @sub_00401194() {\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit_a, "declare void @sub_00401194()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit_b, "define void @sub_00401000() {\n") == null);

    // Byte-identical across the two runs: every unit and every file beside them.
    const stems = [_][]const u8{ "units/unit_0000.ll", "units/unit_0001.ll", "recomp_dispatch.c", "recomp_funcs.h", "manifest.txt", "refusals.txt" };
    for (stems) |stem| {
        const p1 = try std.fmt.allocPrint(gpa, "out1/{s}", .{stem});
        defer gpa.free(p1);
        const p2 = try std.fmt.allocPrint(gpa, "out2/{s}", .{stem});
        defer gpa.free(p2);
        const b1 = try tmp.dir.readFileAlloc(io, p1, gpa, .unlimited);
        defer gpa.free(b1);
        const b2 = try tmp.dir.readFileAlloc(io, p2, gpa, .unlimited);
        defer gpa.free(b2);
        try testing.expectEqualSlices(u8, b1, b2);
    }

    // The manifest keys: base, entry, functions, units, traps, in that order.
    const man = try tmp.dir.readFileAlloc(io, "out1/manifest.txt", gpa, .unlimited);
    defer gpa.free(man);
    const order = [_][]const u8{ "\nlinked_image_base=", "\nentry=", "\nfunctions=401\n", "\nunits=2\n", "\ntraps=0\n", "\ndispatch=" };
    var at: usize = 0;
    for (order) |key| {
        const pos = std.mem.indexOfPos(u8, man, at, key) orelse {
            std.debug.print("manifest key out of order or missing: {s}\n{s}", .{ key, man });
            return error.ManifestKeyOrder;
        };
        at = pos + 1;
    }
}

test "whole: a start outside the file-backed code is a trap-stub at its entry; the module still builds" {
    const gpa = testing.allocator;
    const whole_mod = @import("whole.zig");
    const image = try buildCodeFixture(gpa, &[_]u8{ 0xC3, 0xCC, 0xCC, 0xCC });
    defer gpa.free(image);
    var diag: pe32.Diag = .{};
    const info = try pe32.identify(image, &diag);
    const layout = try pe32.readLayout(gpa, image, info);
    defer layout.deinit(gpa);

    var w = ir.Writer.init(gpa);
    defer w.deinit();
    var traps: std.ArrayList(whole_mod.Trap) = .empty;
    defer traps.deinit(gpa);
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    // 0x00900000 is outside the image: its code cannot be read, so it is a stub, not a module failure.
    const vas = [_]u32{ 0x00401000, 0x00900000 };
    var fallbacks: std.ArrayList(whole_mod.Fallback) = .empty;
    defer fallbacks.deinit(gpa);
    try testing.expect(lift.emitModuleWhole(gpa, &w, image, layout, &vas, &vas, &.{}, 0, &.{}, false, &.{}, &traps, &fallbacks, &errw.writer));
    try testing.expectEqual(@as(usize, 1), traps.items.len);
    try testing.expectEqual(@as(u32, 0x00900000), traps.items[0].va);
    try testing.expectEqual(@as(u32, 0x00900000), traps.items[0].function_va);
    try testing.expectEqualStrings("outside executable file-backed code", traps.items[0].reason);
    try testing.expect(std.mem.indexOf(u8, w.text(), "define void @sub_00900000() {\nentry:\n  call void @pe_recomp_trap(i32 9437184, ptr @.trap.00900000.0)\n  unreachable\n}\n") != null);
    try testing.expect(std.mem.indexOf(u8, w.text(), "define void @sub_00401000() {\n") != null);
    try testing.expectEqualStrings("", errw.written());
}

test "whole: [output] extern_functions are declared in recomp_funcs.h after the functions, in config order" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cfg = "[output]\nextern_functions = [\"thotd_watcom_longjmp\", \"second_fn\"]\n";
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, cfg, "out"));
    const h = try tmp.dir.readFileAlloc(io, "out/recomp_funcs.h", gpa, .unlimited);
    defer gpa.free(h);
    try testing.expect(std.mem.indexOf(u8, h, "void sub_00401010(void);\nvoid thotd_watcom_longjmp(void);\nvoid second_fn(void);\n") != null);
}

test "whole: [output] extern_dispatch adds a mid-function VA to the table and the header; the table stays sorted" {
    const gpa = testing.allocator;
    const io = testing.io;
    // 0x401000 calls 0x401010; 0x401010 is `add eax, 0x11; ret`. 0x401013 (the ret) is inside that function,
    // not a start, so it is a valid extern_dispatch entry.
    var code: [0x20]u8 = @splat(0xCC);
    code[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, "[output]\nextern_dispatch = [0x00401013]\n", "out"));

    const h = try tmp.dir.readFileAlloc(io, "out/recomp_funcs.h", gpa, .unlimited);
    defer gpa.free(h);
    try testing.expect(std.mem.indexOf(u8, h, "void sub_00401010(void);\nvoid sub_00401013(void);\n") != null);

    const d = try tmp.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(d);
    try testing.expect(std.mem.indexOf(u8, d, "  { 0x00401000u, sub_00401000 },\n  { 0x00401010u, sub_00401010 },\n  { 0x00401013u, sub_00401013 },\n") != null);
    try testing.expect(std.mem.indexOf(u8, d, "const uint32_t recomp_dispatch_count = 3;\n") != null);

    // The body is lifted into a unit of its own, so the host supplies nothing.
    const u = try tmp.dir.readFileAlloc(io, "out/units/unit_0001.ll", gpa, .unlimited);
    defer gpa.free(u);
    try testing.expect(std.mem.indexOf(u8, u, "define void @sub_00401013() {\n") != null);
    const f = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(f);
    try testing.expectEqualStrings("", f);

    // The manifest still counts functions, not dispatch entries: the extern entry is not a function.
    const m = try tmp.dir.readFileAlloc(io, "out/manifest.txt", gpa, .unlimited);
    defer gpa.free(m);
    try testing.expect(std.mem.indexOf(u8, m, "functions=2\n") != null);
}

test "whole: an [output] extern_dispatch body that cannot be lifted, or that the config keeps, is a host fallback" {
    const gpa = testing.allocator;
    const io = testing.io;
    // 0x401000: call 0x401010; ret. 0x401010: inc eax; inc eax; jmp 0x401018. 0x401018: inc eax; ret. After it, reached
    // by no code: 0x401020: inc eax; hlt; ret. 0x401028: inc eax; int 3; ret.
    var code: [0x30]u8 = @splat(0xCC);
    code[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code[0x10..0x14].* = .{ 0x40, 0x40, 0xEB, 0x04 };
    code[0x18..0x1A].* = .{ 0x40, 0xC3 };
    code[0x20..0x23].* = .{ 0x40, 0xF4, 0xC3 };
    code[0x28..0x2B].* = .{ 0x40, 0xCC, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const list = "[output]\nextern_dispatch = [0x00401011, 0x00401018, 0x00401020, 0x00401028]\n";
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, "[fallback]\nfunctions = [0x00401018]\n" ++ list, "out"));
    const u = try tmp.dir.readFileAlloc(io, "out/units/unit_0001.ll", gpa, .unlimited);
    defer gpa.free(u);
    try testing.expect(std.mem.indexOf(u8, u, "define void @sub_00401011() {\n") != null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, u, "\ndefine void @sub_"));
    // The body reaches another entry of the list by a tail call, so the host's version of it runs.
    try testing.expect(std.mem.indexOf(u8, u, "musttail call void @sub_00401018()") != null);
    for ([_][]const u8{ "00401018", "00401020", "00401028" }) |va| {
        var buf: [64]u8 = undefined;
        const decl = try std.fmt.bufPrint(&buf, "declare void @sub_{s}()\n", .{va});
        try testing.expectEqual(@as(usize, 1), std.mem.count(u8, u, decl));
    }
    const f = try tmp.dir.readFileAlloc(io, "out/fallback.txt", gpa, .unlimited);
    defer gpa.free(f);
    var lines = std.mem.tokenizeScalar(u8, f, '\n');
    try testing.expectEqualStrings("0x00401018 config [fallback] functions", lines.next().?);
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "0x00401020 "));
    try testing.expect(std.mem.startsWith(u8, lines.next().?, "0x00401028 "));
    try testing.expectEqual(@as(?[]const u8, null), lines.next());
    const t = try tmp.dir.readFileAlloc(io, "out/refusals.txt", gpa, .unlimited);
    defer gpa.free(t);
    try testing.expectEqualStrings("", t);

    // With no liftable entry there is no extra unit.
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, "[output]\nextern_dispatch = [0x00401020]\n", "out2"));
    const m = try tmp.dir.readFileAlloc(io, "out2/manifest.txt", gpa, .unlimited);
    defer gpa.free(m);
    try testing.expect(std.mem.indexOf(u8, m, "units=1\n") != null);
    try testing.expect(std.mem.indexOf(u8, m, "fallback=1\n") != null);
}

test "whole: without [output] extern_dispatch the dispatch table and header name only the function starts" {
    const gpa = testing.allocator;
    const io = testing.io;
    var code: [0x20]u8 = @splat(0xCC);
    code[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, "[seeds]\nfunctions = []\n", "out"));
    const d = try tmp.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(d);
    try testing.expect(std.mem.indexOf(u8, d, "sub_00401013") == null);
    try testing.expect(std.mem.indexOf(u8, d, "const uint32_t recomp_dispatch_count = 2;\n") != null);
}

test "whole: an [output] extern_dispatch VA that is a function start fails with the key named" {
    const gpa = testing.allocator;
    const io = testing.io;
    var code: [0x20]u8 = @splat(0xCC);
    code[0..6].* = .{ 0xE8, 0x0B, 0x00, 0x00, 0x00, 0xC3 };
    code[0x10..0x14].* = .{ 0x83, 0xC0, 0x11, 0xC3 };
    const image = try buildTextImage(gpa, &code);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.createDirPath(io, "out");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[output]\nextern_dispatch = [0x00401010]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const cfg_path = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg_path);
    const out_path = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var err_w = std.Io.Writer.Allocating.init(gpa);
    defer err_w.deinit();
    const args = [_][]const u8{ exe, "--all", "--base", "0x00400000", "--config", cfg_path, "--out", out_path };
    try testing.expectEqual(@as(u8, 1), lift.runWith(io, gpa, &out_w.writer, &err_w.writer, &args));
    try testing.expect(std.mem.indexOf(u8, err_w.written(), "output.extern_dispatch: 0x00401010 is a function start found by analyze") != null);
}

test "whole: a wrapped start is called as __wrap_sub_ from the unit that does not define it; its own unit keeps sub_" {
    const gpa = testing.allocator;
    const io = testing.io;
    // The 401-start fixture: 0x00401000 calls 0x00401194, which the second unit defines. The wrap list names 0x00401194.
    var code: [0x195]u8 = @splat(0xC3);
    code[0] = 0xE8;
    code[1..5].* = .{ 0x8F, 0x01, 0x00, 0x00 };
    const image = try buildCodeFixture(gpa, &code);
    defer gpa.free(image);

    var cfg_w = std.Io.Writer.Allocating.init(gpa);
    defer cfg_w.deinit();
    try cfg_w.writer.writeAll("[seeds]\nfunctions = [");
    var va: u32 = 0x00401005;
    while (va <= 0x00401194) : (va += 1) {
        if (va != 0x00401005) try cfg_w.writer.writeAll(", ");
        try cfg_w.writer.print("0x{x:0>8}", .{va});
    }
    try cfg_w.writer.writeAll("]\n[wrap]\nfunctions = [0x00401194]\n");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(@as(u8, 0), try runAllConfigured(gpa, io, &tmp, image, cfg_w.written(), "out"));

    // The caller's unit calls the wrap name and declares it, and never names the function's own symbol.
    const unit_a = try tmp.dir.readFileAlloc(io, "out/units/unit_0000.ll", gpa, .unlimited);
    defer gpa.free(unit_a);
    try testing.expect(std.mem.indexOf(u8, unit_a, "  call void @__wrap_sub_00401194()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit_a, "declare void @__wrap_sub_00401194()\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit_a, "@sub_00401194") == null);

    // The defining unit keeps its define and has no wrap name in it.
    const unit_b = try tmp.dir.readFileAlloc(io, "out/units/unit_0001.ll", gpa, .unlimited);
    defer gpa.free(unit_b);
    try testing.expect(std.mem.indexOf(u8, unit_b, "define void @sub_00401194() {\n") != null);
    try testing.expect(std.mem.indexOf(u8, unit_b, "__wrap_") == null);

    // The dispatch table names the wrapped start __wrap_sub_, the others sub_; the funcs header declares both names.
    const disp = try tmp.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(disp);
    try testing.expect(std.mem.indexOf(u8, disp, "  { 0x00401194u, __wrap_sub_00401194 },\n") != null);
    try testing.expect(std.mem.indexOf(u8, disp, "  { 0x00401000u, sub_00401000 },\n") != null);
    const funcs = try tmp.dir.readFileAlloc(io, "out/recomp_funcs.h", gpa, .unlimited);
    defer gpa.free(funcs);
    try testing.expect(std.mem.indexOf(u8, funcs, "void sub_00401194(void);\nvoid __wrap_sub_00401194(void);\n") != null);
}

test "whole: a wrap VA that is not a function start fails with the file and wrap.functions, and writes nothing" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.createDirPath(io, "out");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[wrap]\nfunctions = [0x00402000]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg);
    const out_path = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--all", "--base", "0x00400000", "--config", cfg, "--out", out_path };
    try testing.expectEqual(@as(u8, 1), lift.runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "lift.toml: wrap.functions: 0x00402000 is not a function start found by analyze") != null);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/recomp_dispatch.c", .{})));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "out/units", .{})));
    try testing.expectEqualStrings("", out_w.written());
}

test "whole: [wrap] functions shift with the rebase delta, as the other config VAs do" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeRelocFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.createDirPath(io, "out");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    // The base is taken from the config (no --base), so the input's 0x00401000 is emitted at 0x10001000.
    try tmp.dir.writeFile(io, .{ .sub_path = "in/lift.toml", .data = "[image]\nbase = 0x10000000\n[wrap]\nfunctions = [0x00401000]\n" });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const cfg = try tmp.dir.realPathFileAlloc(io, "in/lift.toml", gpa);
    defer gpa.free(cfg);
    const out_path = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    const args = [_][]const u8{ exe, "--all", "--config", cfg, "--out", out_path };
    const rc = lift.runWith(io, gpa, &out_w.writer, &errw.writer, &args);
    if (rc != 0) std.debug.print("lift corpus: shifted --all exited {d}:\n{s}", .{ rc, errw.written() });
    try testing.expectEqual(@as(u8, 0), rc);
    const disp = try tmp.dir.readFileAlloc(io, "out/recomp_dispatch.c", gpa, .unlimited);
    defer gpa.free(disp);
    try testing.expect(std.mem.indexOf(u8, disp, "  { 0x10001000u, __wrap_sub_10001000 },\n") != null);
    try testing.expect(std.mem.indexOf(u8, disp, "  { 0x10001010u, sub_10001010 },\n") != null);
    const funcs = try tmp.dir.readFileAlloc(io, "out/recomp_funcs.h", gpa, .unlimited);
    defer gpa.free(funcs);
    try testing.expect(std.mem.indexOf(u8, funcs, "void __wrap_sub_10001000(void);\n") != null);
}

test "whole: --out inside the input folder is refused before any write" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "in");
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const in_dir = try tmp.dir.realPathFileAlloc(io, "in", gpa);
    defer gpa.free(in_dir);
    const args = [_][]const u8{ exe, "--all", "--base", "0x00400000", "--out", in_dir };
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var errw = std.Io.Writer.Allocating.init(gpa);
    defer errw.deinit();
    try testing.expectEqual(@as(u8, 1), lift.runWith(io, gpa, &out_w.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "inside the input file's folder") != null);
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "in/units", .{})));
    try testing.expect(std.meta.isError(tmp.dir.statFile(io, "in/recomp_dispatch.c", .{})));
    try testing.expectEqualStrings("", out_w.written());
}

test "interop: an unresolved indirect call logs its target and continues with eax zero" {
    const gpa = testing.allocator;
    // mov eax, 0x00402010; call eax; add eax, 5; ret. 0x00402010 is data: no dispatch entry and no
    // import, so the call misses. After the miss eax is zero, so the add leaves 5.
    const code = [_]u8{ 0xB8, 0x10, 0x20, 0x40, 0x00, 0xFF, 0xD0, 0x83, 0xC0, 0x05, 0xC3 };
    const image = try buildInteropFixture(gpa, &code);
    defer gpa.free(image);

    // Stop mode (the default): the report logs the target and exits with status 3, as in Phase 4.
    const stop = try runInterop(gpa, testing.io, image, false);
    defer gpa.free(stop.stdout);
    defer gpa.free(stop.ll);
    try testing.expectEqual(@as(u8, 3), stop.code);
    try testing.expectEqualStrings("unresolved 0x00402010\n", stop.stdout);

    // Continue mode: the report returns, the call's continuation runs, and the add lands on zero.
    const cont = try runInterop(gpa, testing.io, image, true);
    defer gpa.free(cont.stdout);
    defer gpa.free(cont.ll);
    try testing.expectEqual(@as(u8, 0), cont.code);
    const head = "unresolved 0x00402010\n";
    try testing.expect(std.mem.startsWith(u8, cont.stdout, head));
    const rest = cont.stdout[head.len..];
    try testing.expect(std.mem.startsWith(u8, rest, "5 "));
    const line_end = std.mem.indexOfScalar(u8, rest, '\n') orelse return error.MalformedResult;
    try testing.expectEqual(@as(?i64, 0), espDelta(rest[0..line_end]));
    // The instruction after each report is the continuation, not a terminator. (The entry's kind guard
    // ends in a terminator of its own, so the whole module is not searched.)
    var at: usize = 0;
    var reports: usize = 0;
    while (std.mem.indexOfPos(u8, cont.ll, at, "call void @pe_recomp_unresolved")) |p| {
        reports += 1;
        const nl = std.mem.indexOfScalar(u8, cont.ll[p..], '\n') orelse return error.MalformedResult;
        const next = cont.ll[p + nl + 1 ..];
        try testing.expect(!std.mem.startsWith(u8, next, "  unreachable"));
        at = p + 1;
    }
    try testing.expectEqual(@as(usize, 1), reports);
    std.debug.print("lift corpus: unresolved call 0x00402010 logged; continue mode left eax=5 after the add\n", .{});
}

test "interop: an import call reaches its host shim through the resolve chain" {
    const gpa = testing.allocator;
    // mov eax, 0x7F000010; call eax; ret. The VA is an import shim: recomp_is_import claims it, and
    // the import lookup answers, so the call never reaches pe_recomp_unresolved.
    const code = [_]u8{ 0xB8, 0x10, 0x00, 0x00, 0x7F, 0xFF, 0xD0, 0xC3 };
    const image = try buildInteropFixture(gpa, &code);
    defer gpa.free(image);
    const run = try runInterop(gpa, testing.io, image, false);
    defer gpa.free(run.stdout);
    defer gpa.free(run.ll);

    try testing.expectEqual(@as(u8, 0), run.code);
    try testing.expect(std.mem.indexOf(u8, run.stdout, "unresolved") == null);
    // The shim writes eax = 0x11223344 and pops the dummy return address, so the result line
    // carries that eax and an esp delta of zero.
    var want: [16]u8 = undefined;
    const prefix = try std.fmt.bufPrint(&want, "{d} ", .{@as(u32, 0x11223344)});
    try testing.expect(std.mem.startsWith(u8, run.stdout, prefix));
    const line_end = std.mem.indexOfScalar(u8, run.stdout, '\n') orelse return error.MalformedResult;
    try testing.expectEqual(@as(?i64, 0), espDelta(run.stdout[0..line_end]));
    std.debug.print("lift corpus: import call 0x7F000010 reached its shim: eax=0x11223344, esp delta 0\n", .{});
}

// ---- Runtime reports (plan 06-06): runtime/pe_recomp_rt.c, driven by test/lift/rt_driver.c ----

/// What a child printed and how it ended. `out` and `err` are owned by the caller (see deinit).
const Captured = struct {
    out: []u8,
    err: []u8,
    term: std.process.Child.Term,

    fn deinit(self: Captured, gpa: std.mem.Allocator) void {
        gpa.free(self.out);
        gpa.free(self.err);
    }
};

/// Run `argv` to its end with stdout and stderr captured. `env` replaces the child's environment when set.
fn runCaptured(gpa: std.mem.Allocator, io: std.Io, argv: []const []const u8, env: ?*const std.process.Environ.Map) !Captured {
    const res = try std.process.run(gpa, io, .{ .argv = argv, .environ_map = env });
    return .{ .out = res.stdout, .err = res.stderr, .term = res.term };
}

/// Build test/lift/rt_driver.c with runtime/pe_recomp_rt.c against the pinned header into `dir_path`.
/// Returns the driver's path (owned by the caller). `inc` is the `-I<recomp32 dir>` argument.
fn buildRuntimeDriver(gpa: std.mem.Allocator, io: std.Io, dir_path: []const u8, inc: []const u8) ![]u8 {
    const bin = try joinPath(gpa, dir_path, "rt_driver");
    errdefer gpa.free(bin);
    const argv = [_][]const u8{ "zig", "cc", "-std=c11", inc, "test/lift/rt_driver.c", "runtime/pe_recomp_rt.c", "-o", bin };
    try runChecked(gpa, io, &argv);
    return bin;
}

test "runtime: the first miss per target logs its target and caller, later misses count, and the summary follows" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the runtime driver did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const bin = try buildRuntimeDriver(gpa, io, dir_path, inc);
    defer gpa.free(bin);

    const argv = [_][]const u8{ bin, "miss" };
    const run = try runCaptured(gpa, io, &argv, null);
    defer run.deinit(gpa);
    try testing.expect(run.term == .exited);
    try testing.expectEqual(@as(u8, 0), run.term.exited);
    // Two misses on 0x00402000 and one on 0x00402004: one line per target, then the summary at exit.
    try testing.expectEqualStrings(
        "pe_recomp_unresolved: target 0x00402000 from 0x00401010\n" ++
            "pe_recomp_unresolved: target 0x00402004 from 0x00401010\n" ++
            "pe_recomp_unresolved: 3 misses, 2 distinct targets\n",
        run.err,
    );
}

test "runtime: more targets than the table holds are counted in an overflow line, not printed" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the runtime overflow case did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const bin = try buildRuntimeDriver(gpa, io, dir_path, inc);
    defer gpa.free(bin);

    const argv = [_][]const u8{ bin, "overflow" };
    const run = try runCaptured(gpa, io, &argv, null);
    defer run.deinit(gpa);
    try testing.expect(run.term == .exited);
    try testing.expectEqual(@as(u8, 0), run.term.exited);
    // 4096 distinct targets fill the table and each prints once; the 5 that follow are overflow misses.
    try testing.expectEqual(@as(usize, 4096), std.mem.count(u8, run.err, "pe_recomp_unresolved: target 0x"));
    try testing.expect(std.mem.endsWith(
        u8,
        run.err,
        "pe_recomp_unresolved: 4101 misses, 4096 distinct targets\n" ++
            "pe_recomp_unresolved: 5 misses on targets past the 4096-slot table (not counted per target)\n",
    ));
}

test "runtime: PE_RECOMP_STRICT_UNRESOLVED exits 3 at the first miss, after its line" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the strict runtime case did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const bin = try buildRuntimeDriver(gpa, io, dir_path, inc);
    defer gpa.free(bin);

    var env = std.process.Environ.Map.init(gpa);
    defer env.deinit();
    try env.put("PE_RECOMP_STRICT_UNRESOLVED", "1");
    const argv = [_][]const u8{ bin, "miss" };
    const run = try runCaptured(gpa, io, &argv, &env);
    defer run.deinit(gpa);
    try testing.expect(run.term == .exited);
    try testing.expectEqual(@as(u8, 3), run.term.exited);
    try testing.expectEqualStrings(
        "pe_recomp_unresolved: target 0x00402000 from 0x00401010\n" ++
            "pe_recomp_unresolved: 1 misses, 1 distinct targets\n",
        run.err,
    );
}

test "runtime: pe_recomp_trap logs its VA and reason and exits 4" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the runtime trap case did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const bin = try buildRuntimeDriver(gpa, io, dir_path, inc);
    defer gpa.free(bin);

    const argv = [_][]const u8{ bin, "trap" };
    const run = try runCaptured(gpa, io, &argv, null);
    defer run.deinit(gpa);
    try testing.expect(run.term == .exited);
    try testing.expectEqual(@as(u8, 4), run.term.exited);
    try testing.expectEqualStrings("pe_recomp_trap: 0x00401005: trap instruction (Phase 6)\n", run.err);
    try testing.expectEqualStrings("", run.out);
}

test "whole: the output folder carries runtime/pe_recomp_rt.c with the same bytes as the repository file" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);

    const copy = try tmp.dir.readFileAlloc(io, "out/pe_recomp_rt.c", gpa, .unlimited);
    defer gpa.free(copy);
    const source = try std.Io.Dir.cwd().readFileAlloc(io, "runtime/pe_recomp_rt.c", gpa, .unlimited);
    defer gpa.free(source);
    try testing.expectEqualSlices(u8, source, copy);
}

test "runtime: pe_recomp_rt.c compiles with zig cc -std=c11 -Wall -Werror against the pinned header" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the runtime compile check did not run\n", .{});
        return error.SkipZigTest;
    };
    const inc = try std.fmt.allocPrint(gpa, "-I{s}", .{std.mem.span(dir_ptr)});
    defer gpa.free(inc);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", gpa);
    defer gpa.free(dir_path);
    const obj = try joinPath(gpa, dir_path, "pe_recomp_rt.o");
    defer gpa.free(obj);
    const argv = [_][]const u8{ "zig", "cc", "-c", "-std=c11", "-Wall", "-Werror", inc, "runtime/pe_recomp_rt.c", "-o", obj };
    try runChecked(gpa, io, &argv);
}

// ---- --trace-enter (plan 06-06) ----

/// `runWholeLift` with `extra` appended to the `lift --all` arguments.
fn runWholeLiftWith(gpa: std.mem.Allocator, io: std.Io, tmp: *testing.TmpDir, image: []const u8, extra: []const []const u8) !void {
    try tmp.dir.createDir(io, "in", .default_dir);
    try tmp.dir.createDir(io, "out", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "in/game.exe", .data = image });
    const exe = try tmp.dir.realPathFileAlloc(io, "in/game.exe", gpa);
    defer gpa.free(exe);
    const out_path = try tmp.dir.realPathFileAlloc(io, "out", gpa);
    defer gpa.free(out_path);
    var out_w = std.Io.Writer.Allocating.init(gpa);
    defer out_w.deinit();
    var err_w = std.Io.Writer.Allocating.init(gpa);
    defer err_w.deinit();
    var args: std.ArrayList([]const u8) = .empty;
    defer args.deinit(gpa);
    try args.appendSlice(gpa, &.{ exe, "--all", "--base", "0x00400000", "--out", out_path });
    try args.appendSlice(gpa, extra);
    const rc = lift.runWith(io, gpa, &out_w.writer, &err_w.writer, args.items);
    if (rc != 0) {
        std.debug.print("lift corpus: lift --all {any} exited {d}:\n{s}", .{ extra, rc, err_w.written() });
        return error.LiftFailed;
    }
}

/// The unit text for the two-function fixture without --trace-enter. Plan 06-06 recorded 14135 bytes (SHA-256
/// 37de9b54...). Plan 06-08b changed the entry guard (D-20: the status word comes from pe_recomp_entry_word), so
/// the unit grew to 14643 bytes; that is the only change, and the new digest is below. --trace-enter stays off.
const whole_plan05_unit_len: usize = 14643;
const whole_plan05_unit_sha256 = "c469c174f07956b9718c47d832ea632330a7254efd245a27f81f3155bc8ac9f8";

test "whole: without --trace-enter the unit matches the pinned golden (entry guard changed in plan 06-08b)" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLift(gpa, io, &tmp, image);
    const unit = try tmp.dir.readFileAlloc(io, "out/units/unit_0000.ll", gpa, .unlimited);
    defer gpa.free(unit);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(unit, &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    try testing.expectEqual(whole_plan05_unit_len, unit.len);
    try testing.expectEqualStrings(whole_plan05_unit_sha256, &hex);
    try testing.expect(std.mem.indexOf(u8, unit, "recomp_trace_enter") == null);
}

/// The index just after the first occurrence of `needle` in `text`, or a test failure.
fn indexAfter(text: []const u8, needle: []const u8) !usize {
    const at = std.mem.indexOf(u8, text, needle) orelse return error.MissingLine;
    return at + needle.len;
}

test "whole: --trace-enter calls recomp_trace_enter once per entry, after g_cur_func and the flag read-in, and declares it once" {
    const gpa = testing.allocator;
    const io = testing.io;
    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLiftWith(gpa, io, &tmp, image, &.{"--trace-enter"});
    const unit = try tmp.dir.readFileAlloc(io, "out/units/unit_0000.ll", gpa, .unlimited);
    defer gpa.free(unit);

    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, unit, "declare void @recomp_trace_enter(i32)\n"));
    try testing.expectEqual(@as(usize, 2), std.mem.count(u8, unit, "  call void @recomp_trace_enter(i32 "));
    for ([_]u32{ 0x00401000, 0x00401010 }) |va| {
        var buf_store: [128]u8 = undefined;
        var buf_call: [128]u8 = undefined;
        var buf_block: [256]u8 = undefined;
        const va_dec: i32 = @bitCast(va);
        const cur_store = try std.fmt.bufPrint(&buf_store, "  store i32 {d}, ptr @g_cur_func, align 4\n", .{va_dec});
        const at_store = try indexAfter(unit, cur_store);
        const trace_call = try std.fmt.bufPrint(&buf_call, "  call void @recomp_trace_enter(i32 {d})\n", .{va_dec});
        const at_call = try indexAfter(unit, trace_call) - trace_call.len;
        try testing.expect(at_store < at_call);
        // The trace block: its own label, the call, and the branch on to the start block.
        const block = try std.fmt.bufPrint(&buf_block, "trace_{x:0>8}:\n{s}  br label %b_{x:0>8}\n", .{ va, trace_call, va });
        try testing.expect(std.mem.indexOf(u8, unit, block) != null);
        // The flags are read in between the g_cur_func store and the call, and no host global is stored there.
        const seg = unit[at_store..at_call];
        try testing.expect(std.mem.indexOf(u8, seg, "load i32, ptr @g_flag_a") != null);
        var lines = std.mem.splitScalar(u8, seg, '\n');
        while (lines.next()) |raw| {
            const l = std.mem.trim(u8, raw, " ");
            if (std.mem.startsWith(u8, l, "store ") and std.mem.indexOf(u8, l, "ptr @g_") != null) {
                std.debug.print("lift corpus: a host global is stored before recomp_trace_enter: {s}\n", .{l});
                return error.PublishBeforeTrace;
            }
        }
    }
}

test "trace: the trace call follows the g_cur_func store and the flag read-in in the order RECOMP_ENTER gives" {
    const gpa = testing.allocator;
    const io = testing.io;
    const dir_ptr = std.c.getenv("PE_RECOMP_RECOMP32_DIR") orelse {
        std.debug.print("skipped: PE_RECOMP_RECOMP32_DIR not set; the RECOMP_ENTER order check did not run\n", .{});
        return error.SkipZigTest;
    };
    const header = try joinPath(gpa, std.mem.span(dir_ptr), "recomp_types.h");
    defer gpa.free(header);
    const hdr_text = try std.Io.Dir.cwd().readFileAlloc(io, header, gpa, .unlimited);
    defer gpa.free(hdr_text);
    // The macro this emission copies (recomp_types.h:1551, RECOMP_TRACE build): the order is the test's source.
    try testing.expect(std.mem.indexOf(u8, hdr_text, "#define RECOMP_ENTER(va) do { g_cur_func = (va); RECOMP_FLAGS_IN(); recomp_trace_enter(va); } while (0)") != null);

    const image = try buildWholeFixture(gpa);
    defer gpa.free(image);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try runWholeLiftWith(gpa, io, &tmp, image, &.{"--trace-enter"});
    const unit = try tmp.dir.readFileAlloc(io, "out/units/unit_0000.ll", gpa, .unlimited);
    defer gpa.free(unit);
    const at_cur = try indexAfter(unit, "  store i32 4198400, ptr @g_cur_func, align 4\n");
    const at_flag_read = try indexAfter(unit, "load i32, ptr @g_flag_a, align 4\n");
    const at_trace = try indexAfter(unit, "  call void @recomp_trace_enter(i32 4198400)\n");
    try testing.expect(at_cur < at_flag_read);
    try testing.expect(at_flag_read < at_trace);
}

test "lift: --trace-enter needs --all" {
    const io = testing.io;
    var out = std.Io.Writer.Allocating.init(testing.allocator);
    defer out.deinit();
    var errw = std.Io.Writer.Allocating.init(testing.allocator);
    defer errw.deinit();
    const args = [_][]const u8{ "x.exe", "--function", "0x00401000", "--trace-enter" };
    try testing.expectEqual(@as(u8, 2), lift.runWith(io, testing.allocator, &out.writer, &errw.writer, &args));
    try testing.expect(std.mem.indexOf(u8, errw.written(), "--trace-enter needs --all") != null);
    try testing.expectEqual(@as(usize, 0), out.written().len);
}
