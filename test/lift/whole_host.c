/* Minimal host for whole-program output (plan 06-01, Task 2).
 *
 * Test-only C. It defines the recomp32 globals the lifted units name, reserves the 4 GiB guest
 * range and loads the image at its linked base, the same as harness.c. It defines the resolve
 * symbols the generated dispatch needs: recomp_lookup binary-searches recomp_dispatch_table;
 * the manual and import lookups answer NULL; recomp_is_import is a null pointer. The two reports
 * (pe_recomp_unresolved, pe_recomp_trap) print and exit. Each vector line on stdin calls the
 * entry function (recomp_entry_va) and prints one result line in harness.c's format:
 *   <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp> <esp_delta> <eflags_out_masked>
 * Vector line (stdin, hex): <hexVA> <mask> <eflags_in> <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp>
 * with four more fields, <kind> <a> <b> <cf>, the entry guard's kind and lazy tuple (plan 06-08b; without them the
 * kind is FK_EFLAGS and the tuple is <eflags_in>). The VA is any entry of the dispatch table, so one host can call
 * several functions.
 *
 * Build (by src/lift/corpus.zig): zig cc -std=c11 -D_GNU_SOURCE whole_host.c dispatch.o unit.o
 * The dispatch and the units come from `lift --all` (src/lift/whole.zig).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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
uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp;
ptrdiff_t g_mem_base;
uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf;
uint32_t g_cur_func;
uint32_t g_backedges;

/* The dispatch entry, as recomp_types.h names it (address, func). The generated table is typed by
 * the header; this copy only reads it. */
typedef void (*recomp_func_t)(void);
typedef struct {
    uint32_t address;
    recomp_func_t func;
} recomp_dispatch_entry_t;
extern const recomp_dispatch_entry_t recomp_dispatch_table[];
extern const uint32_t recomp_dispatch_count;
extern const uint32_t recomp_entry_va;

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static unsigned char *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "whole_host: cannot open %s\n", path);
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
        fprintf(stderr, "whole_host: mprotect failed at 0x%llx\n", (unsigned long long)a);
        exit(1);
    }
}

/* Load every section at guest + ImageBase + VirtualAddress. Zero-fill sections stay zero. */
static void load_image(const unsigned char *img, size_t n, unsigned char *guest) {
    if (n < 64) {
        fprintf(stderr, "whole_host: image too short\n");
        exit(1);
    }
    uint32_t pe = rd32(img + 0x3c);
    if ((uint64_t)pe + 24 + 96 > n) {
        fprintf(stderr, "whole_host: image header is outside the file\n");
        exit(1);
    }
    const unsigned char *coff = img + pe + 4;
    uint32_t nsec = rd16(coff + 2);
    uint32_t optsz = rd16(coff + 16);
    const unsigned char *opt = coff + 20;
    uint32_t image_base = rd32(opt + 28);
    const unsigned char *tab = opt + optsz;
    if ((uint64_t)(tab - img) + 40u * nsec > n) {
        fprintf(stderr, "whole_host: section table is outside the file\n");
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
            fprintf(stderr, "whole_host: section data is outside the file\n");
            exit(1);
        }
        memcpy(guest + image_base + va, img + rawptr, copy);
    }
}

/* The dispatch lookup a lifted indirect call or jump names: a binary search over the table, which
 * the generator emits sorted ascending by VA and unique. */
recomp_func_t recomp_lookup(uint32_t va) {
    unsigned lo = 0, hi = recomp_dispatch_count;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        uint32_t v = recomp_dispatch_table[mid].address;
        if (v == va) return recomp_dispatch_table[mid].func;
        if (v < va) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

/* The resolve chain's other names (recomp_types.h:1314-1322, recomp_resolve at 1334-1349), the same
 * as harness.c: no manual overrides, and the shim range 0x7F000000..0x7FFFFFFF is imported. */
static int is_import_va(uint32_t va) { return va >= 0x7F000000u && va <= 0x7FFFFFFFu; }
static int import_claim(uint32_t va) { return is_import_va(va); }
/* Pops the dummy return address like a 0-argument stdcall ret (see harness.c). */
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

/* The yield hook a lifted loop names (recomp_types.h). The hook counts the yields; the runner
 * reads the count from stderr. */
static unsigned long long yield_count;
static void yield_hook(void) { yield_count++; }
void (*recomp_yield_hook)(void) = yield_hook;

/* An indirect transfer whose target is not a dispatch entry: the run stops with status 3 and
 * the VA on stdout, rather than jumping anywhere. */
void pe_recomp_unresolved(uint32_t va) {
    printf("unresolved 0x%08X\n", va);
    fflush(stdout);
    exit(3);
}

/* A trapped instruction (plan 06-03): the unit calls this with the trapped VA and the fixed reason,
 * and never gets a return. The run stops with status 4 and both on stdout. The entry-kind guard
 * passes the kind value in the VA argument, with the reason "entry flag kind". */
void pe_recomp_trap(uint32_t va, const char *reason) {
    printf("trap 0x%08X %s\n", va, reason);
    fflush(stdout);
    exit(4);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: whole_host <image.exe>  (vector lines on stdin)\n");
        return 2;
    }
    size_t img_n;
    unsigned char *img = read_file(argv[1], &img_n);

    void *res = mmap(NULL, (size_t)GUEST_RANGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (res == MAP_FAILED) {
        fprintf(stderr, "whole_host: cannot reserve guest range 0x00000000-0xFFFFFFFF\n");
        return 1;
    }
    unsigned char *guest = res;
    g_mem_base = (ptrdiff_t)(uintptr_t)guest;
    load_image(img, img_n, guest);
    make_rw(guest, STACK_TOP - STACK_MAP_BYTES, STACK_TOP + PAGE);

    recomp_func_t entry = recomp_lookup(recomp_entry_va);
    if (!entry) {
        fprintf(stderr, "whole_host: entry 0x%08x is not in the dispatch table\n", recomp_entry_va);
        return 1;
    }

    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline(&line, &cap, stdin)) > 0) {
        unsigned int va, mask, ef, eax, ecx, edx, ebx, esi, edi, ebp;
        /* Optional fields (plan 06-08b): the entry kind and the lazy tuple. Without them the kind is FK_EFLAGS
         * and the tuple is the word, as before. */
        unsigned int kind = 8, fa = 0, fb = 0, fcf = 0;
        int nf = sscanf(line, "%x %x %x %x %x %x %x %x %x %x %x %x %x %x", &va, &mask, &ef, &eax, &ecx, &edx, &ebx,
                        &esi, &edi, &ebp, &kind, &fa, &fb, &fcf);
        if (nf != 10 && nf != 14) {
            fprintf(stderr, "whole_host: bad vector line: %s", line);
            return 1;
        }
        if (nf == 10) {
            kind = 8;
            fa = ef;
            fb = 0;
            fcf = ef & 1u;
        }
        /* Any VA in the dispatch table is callable: the test drives several functions through one host. */
        recomp_func_t fn = recomp_lookup(va);
        if (!fn) {
            fprintf(stderr, "whole_host: vector VA 0x%08x is not in the dispatch table\n", va);
            return 1;
        }
        g_eax = eax;
        g_ecx = ecx;
        g_edx = edx;
        g_ebx = ebx;
        g_esi = esi;
        g_edi = edi;
        g_ebp = ebp;
        /* The host's call pushes RETADDR at STACK_TOP - 4; the entry sees esp there. */
        g_esp = STACK_TOP - 4;
        uint32_t ret = RETADDR;
        memcpy(guest + STACK_TOP - 4, &ret, sizeof ret);
        /* The default is FK_EFLAGS with the word in g_flag_a (the entry guard's kind 8); a 14-field vector sets the
         * kind and the lazy tuple. */
        g_flag_k = kind;
        g_flag_a = fa;
        g_flag_b = fb;
        g_flag_cf = fcf;
        g_cur_func = va;

        fn();

        printf("%u %u %u %u %u %u %u %d %u\n", g_eax, g_ecx, g_edx, g_ebx, g_esi, g_edi, g_ebp,
               (int32_t)(g_esp - STACK_TOP), g_flag_a & mask);
        fprintf(stderr, "cur_func=0x%08X yields=%llu\n", g_cur_func, yield_count);
    }
    free(line);
    fflush(stdout);
    return 0;
}
