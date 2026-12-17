/* Test driver for runtime/pe_recomp_rt.c (plan 06-06). Built by src/lift/corpus.zig with the runtime
 * and the recomp32 header. The one argument picks the case:
 *   miss      two misses on 0x00402000 and one on 0x00402004, from the caller 0x00401010
 *   overflow  4096 distinct targets, then 5 more: the table fills, the 5 are counted as overflow
 *   trap      pe_recomp_trap at 0x00401005 with the Phase 6 reason (exits 4 inside the runtime)
 * The strict case is the `miss` case run with PE_RECOMP_STRICT_UNRESOLVED set.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "recomp_types.h"

/* The header declares g_cur_func extern; the host defines it. The driver is that host here. */
uint32_t g_cur_func;

void pe_recomp_unresolved(uint32_t target);
void pe_recomp_trap(uint32_t va, const char *reason);

int main(int argc, char **argv) {
    unsigned i;
    if (argc != 2) return 2;
    g_cur_func = 0x00401010u;
    if (strcmp(argv[1], "miss") == 0) {
        pe_recomp_unresolved(0x00402000u);
        pe_recomp_unresolved(0x00402000u);
        pe_recomp_unresolved(0x00402004u);
        return 0;
    }
    if (strcmp(argv[1], "overflow") == 0) {
        for (i = 0; i < 4096u + 5u; i++) pe_recomp_unresolved(0x00500000u + i * 16u);
        return 0;
    }
    if (strcmp(argv[1], "trap") == 0) {
        pe_recomp_trap(0x00401005u, "trap instruction (Phase 6)");
        return 0; /* not reached: the trap exits */
    }
    return 2;
}
