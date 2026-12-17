/* pe_recomp_rt.c: generic host reports for whole-program output (Phase 6, plan 06-06).
 *
 * `lift --all` copies this file into every output folder, so the output builds without the
 * pe-recomp tree. It needs only the recomp32 header (recomp_types.h, found on the compile line
 * with -I) and reads the header's g_cur_func. It defines the two reports the lifted code calls:
 *
 *   void pe_recomp_unresolved(uint32_t target)
 *     An indirect transfer whose target no lookup answers. The first miss for each target prints
 *         pe_recomp_unresolved: target 0x<VA8> from 0x<VA8>
 *     where the second VA is g_cur_func (the caller). Later misses for the same target are counted
 *     and not printed. The function returns, so the lifted code goes on with eax = 0, as the
 *     header's RECOMP_ICALL does. At exit it prints
 *         pe_recomp_unresolved: <misses> misses, <distinct> distinct targets
 *     When more than PE_RECOMP_SLOTS targets are missed, the misses on the targets that did not fit
 *     are counted in one more summary line and not printed.
 *     PE_RECOMP_STRICT_UNRESOLVED (set, non-empty) exits 3 at the first miss, for debugging.
 *
 *   void pe_recomp_trap(uint32_t va, const char *reason)
 *     A trapped instruction, or the entry kind guard (whose va is the kind word). Prints
 *         pe_recomp_trap: 0x<VA8>: <reason>
 *     and exits 4. The harness exits 3 on a miss, so the two cases stay apart.
 *
 * Every line goes to stderr, so stdout stays the game's.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* The caller's VA: every lifted function stores its own VA here on entry (recomp_types.h g_cur_func). Declared,
 * not included, so this file builds with no -I: the test harnesses compile it without the pinned header
 * (plan 06-08b). The type and the name match the header's declaration. */
extern uint32_t g_cur_func;

#define PE_RECOMP_SLOTS 4096u

struct pe_recomp_slot {
    uint32_t target;
    unsigned long long count; /* 0 marks an empty slot */
};

static struct pe_recomp_slot pe_recomp_slots[PE_RECOMP_SLOTS];
static unsigned pe_recomp_used;
static unsigned long long pe_recomp_misses;
static unsigned long long pe_recomp_overflow_misses;
static int pe_recomp_registered;
static int pe_recomp_strict;

static void pe_recomp_summary(void) {
    fprintf(stderr, "pe_recomp_unresolved: %llu misses, %u distinct targets\n", pe_recomp_misses,
            pe_recomp_used);
    if (pe_recomp_overflow_misses != 0)
        fprintf(stderr,
                "pe_recomp_unresolved: %llu misses on targets past the %u-slot table (not counted per target)\n",
                pe_recomp_overflow_misses, PE_RECOMP_SLOTS);
}

/* Weak: a test harness defines its own report (harness.c, whole_host.c) and links this file for the entry
 * word. The strong definition wins, so the harness keeps its own behaviour. */
__attribute__((weak)) void pe_recomp_unresolved(uint32_t target) {
    unsigned n;
    uint32_t h;

    if (!pe_recomp_registered) {
        const char *s = getenv("PE_RECOMP_STRICT_UNRESOLVED");
        pe_recomp_registered = 1;
        pe_recomp_strict = (s != NULL && s[0] != '\0');
        atexit(pe_recomp_summary);
    }
    pe_recomp_misses++;

    /* Open addressing with linear probing over a fixed table; the probe visits every slot once. */
    h = (uint32_t)(target * 2654435761u) >> 20;
    for (n = 0; n < PE_RECOMP_SLOTS; n++) {
        struct pe_recomp_slot *p = &pe_recomp_slots[(h + n) % PE_RECOMP_SLOTS];
        if (p->count == 0) {
            /* The first miss for this target: it is the only one printed (strict mode stops here). */
            p->target = target;
            p->count = 1;
            pe_recomp_used++;
            fprintf(stderr, "pe_recomp_unresolved: target 0x%08X from 0x%08X\n", (unsigned)target,
                    (unsigned)g_cur_func);
            if (pe_recomp_strict) exit(3);
            return;
        }
        if (p->target == target) {
            p->count++;
            return;
        }
    }
    pe_recomp_overflow_misses++;
}

__attribute__((weak)) void pe_recomp_trap(uint32_t va, const char *reason) {
    fprintf(stderr, "pe_recomp_trap: 0x%08X: %s\n", (unsigned)va, reason);
    exit(4);
}

/* PF of a result's low byte (recomp_types.h recomp_parity8): 1 when the byte has an even number of set bits. */
static uint32_t pe_recomp_parity8(uint8_t v) {
    v ^= (uint8_t)(v >> 4);
    v ^= (uint8_t)(v >> 2);
    v ^= (uint8_t)(v >> 1);
    return (uint32_t)((~v) & 1u);
}

/* The six status flags of a lazy flag kind, as one EFLAGS word, for the entry guard (plan 06-08b, D-20).
 *
 * A port of recomp_eflags (recomp_types.h:691-750) with df = 0. `kind` is the whole kind word: its low byte is
 * the kind (FK_CMP 1 .. FK_EFLAGS 8, with 5 = FK_FCOM) and bits 8 and up the narrow shift (FK_NARROW). `a`,
 * `b` and `cf` are the lazy tuple, held in g_flag_a, g_flag_b and g_flag_cf.
 *
 * Kind 8 returns the word's own status bits. Kind 5 (FK_FCOM) sets ZF, PF and CF as the recomp_cond FK_FCOM table
 * encodes them (less: CF; equal: ZF; unordered: ZF, PF, CF), and SF for less, so the signed conditions follow the
 * table where a flag word can say so (recomp_eflags gives only the carry for FCOM). Kind 3 (FK_TEST) keeps `cf`,
 * as recomp_eflags does: a shift stores the bit it shifted out there. Kinds 0 and above 8 are not entry kinds; the
 * guard traps them, and the word here is only the carry. */
uint32_t pe_recomp_entry_word(uint32_t kind, uint32_t a, uint32_t b, uint32_t cf) {
    uint32_t r = 0, sh = kind >> 8, c = cf & 1u, of = 0, af = 0, e;
    unsigned k = kind & 0xFFu;

    if (k == 8) return (a & (1u | 4u | 0x10u | 0x40u | 0x80u | 0x800u | 0x40000u | 0x200000u)) | 0x202u;

    if (k == 5) {
        int32_t v = (int32_t)a; /* -1 less, 0 equal, 1 greater, 2 unordered */
        uint32_t zf = 0, pf = 0, cfv = 0, sf = 0;
        if (v == 2) {
            zf = pf = cfv = 1;
        } else if (v < 0) {
            cfv = 1;
            sf = 1;
        } else if (v == 0) {
            zf = 1;
        }
        return 0x202u | cfv | (pf << 2) | (zf << 6) | (sf << 7);
    }

    switch (k) {
    case 2: /* ADD */
    case 6: /* INC: the carry is kept */
        r = a + b;
        if (k == 2) c = (r < a);
        of = (~(a ^ b) & (a ^ r)) >> 31;
        af = ((a ^ b ^ r) >> (sh + 4)) & 1u;
        break;
    case 3: /* TEST: the carry is cf, as in recomp_eflags */
        r = a & b;
        break;
    case 4: /* BT: CF is bit b of a */
        r = 0;
        c = (a >> (b & 31)) & 1u;
        break;
    case 1: /* CMP */
    case 7: /* DEC: the carry is kept */
        r = a - b;
        if (k == 1) c = (a < b);
        of = ((a ^ b) & (a ^ r)) >> 31;
        af = ((a ^ b ^ r) >> (sh + 4)) & 1u;
        break;
    default: /* 0 and above 8: no flags are derived, only the carry is reported */
        return 0x202u | c;
    }

    /* recomp_flags_pack: ZF and SF from the whole result, PF from its low byte (shifted by the narrow shift). */
    e = 0x202u | c | (af << 4) | (of << 11);
    if (r == 0) e |= 0x40u;
    e |= (r >> 31) << 7;
    e |= pe_recomp_parity8((uint8_t)(r >> sh)) << 2;
    return e;
}
