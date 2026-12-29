/* recomp32 test host for the lift corpus (plan 04-01, Task 2).
 *
 * Test-only C. It defines the recomp32 globals with the C types from recomp_types.h,
 * reserves the 4 GiB guest range with MAP_NORESERVE, loads the image at its linked base,
 * and for each vector line on stdin calls the lifted function through the dispatch table
 * generated next to it. It prints one result line per vector:
 *   <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp> <esp_delta> <eflags_out_masked>
 * Vector line (stdin, hex, no leading zeros):
 *   <hexVA> <mask> <eflags_in> <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp>
 *
 * Build (by src/lift/corpus.zig): zig cc -std=c11 -D_GNU_SOURCE harness.c dispatch.c lifted.o
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define GUEST_RANGE ((unsigned long long)1 << 32)
#define STACK_TOP 0x70000000u
#define STACK_MAP_BYTES 0x100000u
#define RETADDR 0xDEAD0000u
#define PAGE 0x1000u

/* recomp32 globals: names and types as in recomp_types.h. */
uint32_t g_eax, g_ecx, g_edx, g_ebx, g_esp, g_ebp, g_esi, g_edi;
ptrdiff_t g_mem_base;
uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf;
uint32_t g_cur_func;
/* The fs base: the fixture's .data section, as oracle32.c sets it natively. */
uint32_t g_fs_base = 0x00402000u;
/* The x87 state (recomp_types.h). g_st_i64 is weak there; this host defines it. */
double g_st[8];
int g_fp_top;
uint16_t g_fpu_cw;
int64_t g_st_i64[8];

typedef void (*recomp_func_t)(void);
struct dispatch_entry {
    uint32_t va;
    recomp_func_t fn;
};
extern const struct dispatch_entry recomp_dispatch_table[];
extern const unsigned recomp_dispatch_count;

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static unsigned char *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "harness: cannot open %s\n", path);
        exit(1);
    }
    size_t cap = 1 << 20, len = 0;
    unsigned char *buf = malloc(cap);
    if (!buf) exit(1);
    size_t got;
    while ((got = fread(buf + len, 1, cap - len, f)) > 0) {
        len += got;
        if (len == cap) {
            cap *= 2;
            buf = realloc(buf, cap);
            if (!buf) exit(1);
        }
    }
    fclose(f);
    *n = len;
    return buf;
}

/* Make [lo, hi) read-write, rounded out to whole pages. */
static void make_rw(unsigned char *guest, uint64_t lo, uint64_t hi) {
    uint64_t a = lo & ~(uint64_t)(PAGE - 1);
    uint64_t b = (hi + PAGE - 1) & ~(uint64_t)(PAGE - 1);
    if (b > a && mprotect(guest + a, (size_t)(b - a), PROT_READ | PROT_WRITE) != 0) {
        fprintf(stderr, "harness: mprotect failed at 0x%llx\n", (unsigned long long)a);
        exit(1);
    }
}

/* Load every section at guest + ImageBase + VirtualAddress. Zero-fill sections stay zero. */
static void load_image(const unsigned char *img, size_t n, unsigned char *guest) {
    if (n < 64) {
        fprintf(stderr, "harness: image too short\n");
        exit(1);
    }
    uint32_t pe = rd32(img + 0x3c);
    if ((uint64_t)pe + 24 + 96 > n) {
        fprintf(stderr, "harness: image header is outside the file\n");
        exit(1);
    }
    const unsigned char *coff = img + pe + 4;
    uint32_t nsec = rd16(coff + 2);
    uint32_t optsz = rd16(coff + 16);
    const unsigned char *opt = coff + 20;
    uint32_t image_base = rd32(opt + 28);
    const unsigned char *tab = opt + optsz;
    if ((uint64_t)(tab - img) + 40u * nsec > n) {
        fprintf(stderr, "harness: section table is outside the file\n");
        exit(1);
    }
    for (uint32_t i = 0; i < nsec; i++) {
        const unsigned char *s = tab + 40 * i;
        uint32_t vsize = rd32(s + 8), va = rd32(s + 12), rawsize = rd32(s + 16);
        uint32_t rawptr = rd32(s + 20), ch = rd32(s + 36);
        uint32_t span = vsize ? vsize : rawsize;
        if (span == 0) continue;
        make_rw(guest, (uint64_t)image_base + va, (uint64_t)image_base + va + span);
        if (rawptr == 0 || (ch & 0x80)) continue; /* zero-fill: already zero */
        uint32_t copy = rawsize < span ? rawsize : span;
        if ((uint64_t)rawptr + copy > n) {
            fprintf(stderr, "harness: section data is outside the file\n");
            exit(1);
        }
        memcpy(guest + image_base + va, img + rawptr, copy);
    }
}

/* The dispatch lookup a lifted indirect call or jump names (recomp_types.h recomp_lookup). */
recomp_func_t recomp_lookup(uint32_t va) {
    for (unsigned i = 0; i < recomp_dispatch_count; i++) {
        if (recomp_dispatch_table[i].va == va) return recomp_dispatch_table[i].fn;
    }
    return NULL;
}

/* The resolve chain's other names (recomp_types.h:1314-1322, recomp_resolve at 1334-1349). There are
 * no manual overrides here. recomp_is_import claims the shim range 0x7F000000..0x7FFFFFFF (the range
 * host_lite.c gives import shims), and the import lookup returns the shim, which writes eax. */
static int is_import_va(uint32_t va) { return va >= 0x7F000000u && va <= 0x7FFFFFFFu; }
static int import_claim(uint32_t va) { return is_import_va(va); }
/* The shim returns the way a 0-argument stdcall ret does: it pops the dummy return address the lifted
 * caller pushed (RECOMP_ICALL's PUSH32), so esp is back where the caller left it. */
static void import_stub(void) {
    g_eax = 0x11223344u;
    g_esp += 4;
}
recomp_func_t recomp_lookup_manual(uint32_t va) {
    (void)va;
    return NULL;
}
recomp_func_t recomp_lookup_import(uint32_t va) { return is_import_va(va) ? import_stub : NULL; }
int (*recomp_is_import)(uint32_t) = import_claim;

/* The back-edge counter and yield hook a lifted loop names (recomp_types.h). The hook counts the
 * yields; the runner reads the count from stderr (`yields=`). */
uint32_t g_backedges;
static unsigned long long yield_count;
static void yield_hook(void) { yield_count++; }
void (*recomp_yield_hook)(void) = yield_hook;

/* An indirect transfer whose target no lookup answers (plan 05). The VA is logged on stdout. By default
 * the run stops with status 3, as Phase 4 did. With PE_RECOMP_HARNESS_CONTINUE set and non-empty the
 * report returns, and the lifted code goes on with eax zero (recomp_types.h:1490-1493). */
void pe_recomp_unresolved(uint32_t va) {
    printf("unresolved 0x%08X\n", va);
    fflush(stdout);
    const char *cont = getenv("PE_RECOMP_HARNESS_CONTINUE");
    if (cont && *cont) return;
    exit(3);
}

static recomp_func_t find_fn(uint32_t va) { return recomp_lookup(va); }

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: harness <image.exe>  (vector lines on stdin)\n");
        return 2;
    }
    size_t img_n;
    unsigned char *img = read_file(argv[1], &img_n);

    /* OD-4: reserve the whole guest range; refuse to start if it cannot be reserved. */
    void *res = mmap(NULL, (size_t)GUEST_RANGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (res == MAP_FAILED) {
        fprintf(stderr, "harness: cannot reserve guest range 0x00000000-0xFFFFFFFF\n");
        return 1;
    }
    unsigned char *guest = res;
    g_mem_base = (ptrdiff_t)(uintptr_t)guest;
    load_image(img, img_n, guest);
    make_rw(guest, STACK_TOP - STACK_MAP_BYTES, STACK_TOP + PAGE);

    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline(&line, &cap, stdin)) > 0) {
        unsigned int va, mask, ef, eax, ecx, edx, ebx, esi, edi, ebp;
        if (sscanf(line, "%x %x %x %x %x %x %x %x %x %x", &va, &mask, &ef, &eax, &ecx, &edx, &ebx, &esi, &edi,
                   &ebp) != 10) {
            fprintf(stderr, "harness: bad vector line: %s", line);
            return 1;
        }
        recomp_func_t fn = find_fn(va);
        if (!fn) {
            fprintf(stderr, "harness: no lifted function at 0x%08x\n", va);
            return 1;
        }
        g_eax = eax;
        g_ecx = ecx;
        g_edx = edx;
        g_ebx = ebx;
        g_esi = esi;
        g_edi = edi;
        g_ebp = ebp;
        /* The caller's call pushed RETADDR at STACK_TOP - 4; the callee sees esp there. */
        g_esp = STACK_TOP - 4;
        uint32_t ret = RETADDR;
        memcpy(guest + STACK_TOP - 4, &ret, sizeof ret);
        g_flag_k = 8;
        g_flag_a = ef;
        g_flag_b = 0;
        g_flag_cf = ef & 1u;
        g_cur_func = va;
        /* An empty x87 stack and precision control 53 bits, as oracle32.c loads natively. */
        memset(g_st, 0, sizeof g_st);
        memset(g_st_i64, 0, sizeof g_st_i64);
        g_fp_top = 0;
        g_fpu_cw = 0x027F;

        fn();

        if (g_fp_top != 0) {
            fprintf(stderr, "harness: 0x%08x left g_fp_top = %d\n", va, g_fp_top);
            return 1;
        }
        printf("%u %u %u %u %u %u %u %d %u\n", g_eax, g_ecx, g_edx, g_ebx, g_esi, g_edi, g_ebp,
               (int32_t)(g_esp - STACK_TOP), g_flag_a & mask);
        /* g_cur_func after the vector: the entry function's own VA, restored after every call. */
        fprintf(stderr, "cur_func=0x%08X yields=%llu\n", g_cur_func, yield_count);
    }
    free(line);
    fflush(stdout);
    return 0;
}
