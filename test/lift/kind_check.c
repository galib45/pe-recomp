/* Entry-guard flag check (Phase 6, plan 06-08b, D-20). Test-only C.
 *
 * For entry kinds 1 to 8 and a grid of operands, it reads the 16 condition codes from the EFLAGS word that
 * pe_recomp_entry_word (runtime/pe_recomp_rt.c) returns, and compares each one with two references:
 *
 *   native  the same condition read from the EFLAGS the x86-64 CPU sets for the same operation (inline asm).
 *           Kinds that are an instruction have one: CMP, ADD, TEST, BT, INC, DEC, and 8-bit CMP and ADD for
 *           the narrow kinds. A TEST with carry 1 is a shift (its native word is `shl`), since that is the
 *           only way the header's model produces it. A condition the native op leaves undefined is skipped.
 *   ref     recomp_cond_cf from the pinned header (recomp_types.h). It is what pcrecomp's lazy model says.
 *
 * Output, one line per disagreement:
 *   NATIVE kind=K a=A b=B cf=C cc=N port=P native=V     (must not happen)
 *   REF    kind=K a=A b=B cf=C cc=N port=P ref=R         (a known divergence, see the Zig test)
 * and a summary line. Build (by src/lift/corpus.zig): zig cc -std=c11 -mno-red-zone -I<header dir>
 * test/lift/kind_check.c runtime/pe_recomp_rt.c. -mno-red-zone keeps the pushfq in the asm below live data.
 */
#include <stdint.h>
#include <stdio.h>

#include "recomp_types.h"

/* runtime/pe_recomp_rt.c reads the caller's VA. Nothing here calls a lifted function. */
uint32_t g_cur_func;

uint32_t pe_recomp_entry_word(uint32_t kind, uint32_t a, uint32_t b, uint32_t cf);

#define ALL 0xFFFFu
#define NATIVE_CF_ONLY ((1u << CC_B) | (1u << CC_AE))
/* A shift by one leaves OF defined, but the port's OF is 0 for TEST: the OF-based codes are not compared. */
#define SHIFT_NO_OF (ALL & ~((1u << CC_G) | (1u << CC_GE) | (1u << CC_L) | (1u << CC_LE) | (1u << CC_O) | (1u << CC_NO)))

/* The condition of a jcc/setcc, read from the six status bits of an EFLAGS word (the predicates x86 defines). */
static int cond_of(uint32_t f, int cc) {
    int cf = (int)(f & 1u), pf = (int)((f >> 2) & 1u), zf = (int)((f >> 6) & 1u);
    int sf = (int)((f >> 7) & 1u), of = (int)((f >> 11) & 1u);
    switch (cc) {
    case CC_E:  return zf;
    case CC_NE: return !zf;
    case CC_S:  return sf;
    case CC_NS: return !sf;
    case CC_G:  return !zf && sf == of;
    case CC_GE: return sf == of;
    case CC_L:  return sf != of;
    case CC_LE: return zf || sf != of;
    case CC_A:  return !cf && !zf;
    case CC_AE: return !cf;
    case CC_B:  return cf;
    case CC_BE: return cf || zf;
    case CC_O:  return of;
    case CC_NO: return !of;
    case CC_P:  return pf;
    case CC_NP: return !pf;
    }
    return 0;
}

/* Native EFLAGS after each operation. The pushfq/popq pair reads the flags the instruction set. */
static uint32_t nat_cmp(uint32_t a, uint32_t b) {
    uint64_t f;
    __asm__ volatile("cmpl %2, %1\n\tpushfq\n\tpopq %0" : "=&r"(f) : "r"(a), "r"(b) : "cc");
    return (uint32_t)f;
}
static uint32_t nat_add(uint32_t a, uint32_t b) {
    uint64_t f;
    uint32_t t = a;
    __asm__ volatile("addl %2, %1\n\tpushfq\n\tpopq %0" : "=&r"(f), "+r"(t) : "r"(b) : "cc");
    return (uint32_t)f;
}
static uint32_t nat_test(uint32_t a, uint32_t b) {
    uint64_t f;
    __asm__ volatile("testl %2, %1\n\tpushfq\n\tpopq %0" : "=&r"(f) : "r"(a), "r"(b) : "cc");
    return (uint32_t)f;
}
static uint32_t nat_bt(uint32_t a, uint32_t b) {
    uint64_t f;
    __asm__ volatile("btl %2, %1\n\tpushfq\n\tpopq %0" : "=&r"(f) : "r"(a), "r"(b) : "cc");
    return (uint32_t)f;
}
/* inc and dec keep CF: the carry is set first (bt $0 copies bit 0 of cf into CF). */
static uint32_t nat_inc(uint32_t a, uint32_t cf) {
    uint64_t f;
    uint32_t t = a;
    __asm__ volatile("btl $0, %2\n\tincl %1\n\tpushfq\n\tpopq %0" : "=&r"(f), "+r"(t) : "r"(cf) : "cc");
    return (uint32_t)f;
}
static uint32_t nat_dec(uint32_t a, uint32_t cf) {
    uint64_t f;
    uint32_t t = a;
    __asm__ volatile("btl $0, %2\n\tdecl %1\n\tpushfq\n\tpopq %0" : "=&r"(f), "+r"(t) : "r"(cf) : "cc");
    return (uint32_t)f;
}
static uint32_t nat_shl1(uint32_t a) {
    uint64_t f;
    uint32_t t = a;
    __asm__ volatile("shll $1, %1\n\tpushfq\n\tpopq %0" : "=&r"(f), "+r"(t) :: "cc");
    return (uint32_t)f;
}
static uint32_t nat_cmp8(uint8_t x, uint8_t y) {
    uint64_t f;
    __asm__ volatile("cmpb %b2, %b1\n\tpushfq\n\tpopq %0" : "=&r"(f) : "q"(x), "q"(y) : "cc");
    return (uint32_t)f;
}
static uint32_t nat_add8(uint8_t x, uint8_t y) {
    uint64_t f;
    uint8_t t = x;
    __asm__ volatile("addb %b2, %b1\n\tpushfq\n\tpopq %0" : "=&r"(f), "+q"(t) : "q"(y) : "cc");
    return (uint32_t)f;
}

static const uint32_t vals[] = {0x0,        0x1,        0x2,        0x5,       0x10,       0x55,
                                0x7F,       0x80,       0x1234,     0x7FFFFFFF, 0x80000000, 0xFFFFFFFE,
                                0xFFFFFFFF, 0xFF00,     0xFF};
#define NV ((int)(sizeof vals / sizeof vals[0]))

static long tuples, native_mismatches, ref_divergences;

/* One tuple: the port's word, its 16 conditions, against the native word (when the op has one) and the
 * header's recomp_cond_cf. `defined` is the set of condition codes the native op defines. */
static void check(uint32_t kind, uint32_t a, uint32_t b, uint32_t cf, int has_native, uint32_t native_word,
                  uint32_t defined) {
    uint32_t port = pe_recomp_entry_word(kind, a, b, cf);
    int cc;
    tuples++;
    for (cc = 0; cc < 16; cc++) {
        int p = cond_of(port, cc);
        int ref = recomp_cond_cf(kind, a, b, cc, cf);
        if (has_native && ((defined >> cc) & 1u) && p != cond_of(native_word, cc)) {
            native_mismatches++;
            printf("NATIVE kind=%u a=%08x b=%08x cf=%u cc=%d port=%d native=%d\n", kind, a, b, cf, cc, p,
                   cond_of(native_word, cc));
        }
        if (p != ref) {
            ref_divergences++;
            printf("REF kind=%u a=%08x b=%08x cf=%u cc=%d port=%d ref=%d\n", kind, a, b, cf, cc, p, ref);
        }
    }
}

int main(void) {
    int i, j;
    for (i = 0; i < NV; i++) {
        for (j = 0; j < NV; j++) {
            uint32_t a = vals[i], b = vals[j];
            /* CMP and ADD set every flag they define from the operands; the carry input is ignored. */
            check(FK_CMP, a, b, 0, 1, nat_cmp(a, b), ALL);
            check(FK_ADD, a, b, 0, 1, nat_add(a, b), ALL);
            /* BT: CF is bit b of a; the other flags are undefined, so only the carry codes are compared. */
            check(FK_BT, a, b, 0, 1, nat_bt(a, b), NATIVE_CF_ONLY);
            check(FK_BT, a, b, 1, 1, nat_bt(a, b), NATIVE_CF_ONLY);
            /* TEST with carry 0: the native test clears CF, as the lifter stores it. */
            check(FK_TEST, a, b, 0, 1, nat_test(a, b), ALL);
            /* INC and DEC add or subtract b = 1 (as the lifter passes) and keep the carry they are handed. */
            check(FK_INC, a, 1, 0, 1, nat_inc(a, 0), ALL);
            check(FK_INC, a, 1, 1, 1, nat_inc(a, 1), ALL);
            check(FK_DEC, a, 1, 0, 1, nat_dec(a, 0), ALL);
            check(FK_DEC, a, 1, 1, 1, nat_dec(a, 1), ALL);
        }
        /* TEST with carry 1 is a shift: x << 1 leaves the bit it shifted out (bit 31 of x) in CF. */
        {
            uint32_t x = vals[i] | 0x80000000u;
            uint32_t r = x << 1;
            check(FK_TEST, r, r, 1, 1, nat_shl1(x), SHIFT_NO_OF);
        }
        /* Narrow (8-bit) CMP and ADD: operands are left-aligned by 24, as the lifter stores them. */
        {
            uint8_t x = (uint8_t)vals[i], y = (uint8_t)(vals[(i + 3) % NV]);
            check(FK_NARROW(FK_CMP, 24), (uint32_t)x << 24, (uint32_t)y << 24, 0, 1, nat_cmp8(x, y), ALL);
            check(FK_NARROW(FK_ADD, 24), (uint32_t)x << 24, (uint32_t)y << 24, 0, 1, nat_add8(x, y), ALL);
        }
    }
    /* FK_EFLAGS (kind 8): the word is the flags, so every condition is read from its bits. */
    for (i = 0; i < NV; i++) check(FK_EFLAGS, vals[i], 0, 0, 0, 0, 0);
    /* FK_FCOM (kind 5): a is -1 less, 0 equal, 1 greater, 2 unordered. No native op: the header's table is the
     * reference, and its divergences are reported. */
    {
        int32_t v;
        for (v = -1; v <= 2; v++) check(FK_FCOM, (uint32_t)v, 0, 0, 0, 0, 0);
    }

    printf("kind_check: %ld tuples, %ld native mismatches, %ld reference divergences\n", tuples, native_mismatches,
           ref_divergences);
    return 0;
}
