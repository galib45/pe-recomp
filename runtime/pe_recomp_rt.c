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

#include "recomp_types.h"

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

void pe_recomp_unresolved(uint32_t target) {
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

void pe_recomp_trap(uint32_t va, const char *reason) {
    fprintf(stderr, "pe_recomp_trap: 0x%08X: %s\n", (unsigned)va, reason);
    exit(4);
}
