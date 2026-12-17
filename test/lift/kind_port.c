/* kind_port.c (Phase 6, plan 06-08b, D-20). Test-only C.
 *
 * Reads whole_host's vector lines (14 hex fields: VA mask eflags eax ecx edx ebx esi edi ebp kind a b cf) and
 * prints, for each line, the condition that pe_recomp_entry_word gives for the function at VA. The function at
 * 0x00401000 + 16*i is `setcc al; movzx eax, al; ret` for x86 condition i (0F 90+i), so the lifted function's
 * eax must equal this 0 or 1. The corpus test compares the two outputs line by line.
 *
 * The conditions are named by x86 code, not by CC_* (the setcc opcode order): O NO B AE E NE BE A S NS P NP L GE LE G.
 * Build (by src/lift/corpus.zig): zig cc -std=c11 -D_GNU_SOURCE test/lift/kind_port.c runtime/pe_recomp_rt.c
 */
#include <stdint.h>
#include <stdio.h>

/* runtime/pe_recomp_rt.c reads the caller's VA. Nothing here calls a lifted function. */
uint32_t g_cur_func;

uint32_t pe_recomp_entry_word(uint32_t kind, uint32_t a, uint32_t b, uint32_t cf);

static int cond_x86(uint32_t f, int i) {
    int cf = (int)(f & 1u), pf = (int)((f >> 2) & 1u), zf = (int)((f >> 6) & 1u);
    int sf = (int)((f >> 7) & 1u), of = (int)((f >> 11) & 1u);
    switch (i) {
    case 0:  return of;
    case 1:  return !of;
    case 2:  return cf;
    case 3:  return !cf;
    case 4:  return zf;
    case 5:  return !zf;
    case 6:  return cf || zf;
    case 7:  return !cf && !zf;
    case 8:  return sf;
    case 9:  return !sf;
    case 10: return pf;
    case 11: return !pf;
    case 12: return sf != of;
    case 13: return sf == of;
    case 14: return zf || sf != of;
    case 15: return !zf && sf == of;
    }
    return 0;
}

int main(void) {
    char line[512];
    while (fgets(line, sizeof line, stdin) != NULL) {
        unsigned va, mask, ef, eax, ecx, edx, ebx, esi, edi, ebp, kind, a, b, cf;
        int i;
        if (sscanf(line, "%x %x %x %x %x %x %x %x %x %x %x %x %x %x", &va, &mask, &ef, &eax, &ecx, &edx, &ebx, &esi,
                   &edi, &ebp, &kind, &a, &b, &cf) != 14) {
            fprintf(stderr, "kind_port: bad vector line: %s", line);
            return 1;
        }
        i = (int)((va - 0x00401000u) / 0x10u);
        printf("%d\n", cond_x86(pe_recomp_entry_word(kind, a, b, cf), i));
    }
    return 0;
}
