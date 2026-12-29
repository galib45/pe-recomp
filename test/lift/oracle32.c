/* Native i386 oracle for the lift corpus (plan 04-01, Task 2). Test-only.
 *
 * Runs the ORIGINAL image bytes on the real CPU, so the reference output does not depend
 * on any hand-written expectation. Built with: zig cc -target x86-linux-musl -static -O1.
 *
 * Order of work (threat T-04-03):
 *   1. read the image and every vector line from their inputs;
 *   2. map each image section at its linked VA (MAP_FIXED_NOREPLACE);
 *   3. run the flag selftest (stc/clc; ret must show CF set/clear);
 *   4. enter SECCOMP_MODE_STRICT, which allows only read, write and exit;
 *   5. run each vector, format with snprintf, write with a raw syscall, exit with a raw syscall.
 *
 * Vector and result line formats match harness.c.
 * --selftest runs step 3 only.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_SET_SECCOMP
#define PR_SET_SECCOMP 22
#endif
#ifndef SECCOMP_MODE_STRICT
#define SECCOMP_MODE_STRICT 1
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define PAGE 0x1000u

/* Shared with the trampoline below by absolute address. */
uint32_t guest_in[8];  /* eax ecx edx ebx esi edi ebp eflags */
uint32_t guest_out[8]; /* eax ecx edx ebx esi edi ebp eflags */
uint32_t guest_esp_before;
uint32_t guest_esp_after;
uint32_t guest_target;

void guest_run(void);

/* Load registers and EFLAGS from guest_in, call guest_target, capture registers, EFLAGS
 * and esp. Only absolute memory operands are used, so no register is reserved as a base. */
__asm__(
    ".text\n"
    ".globl guest_run\n"
    ".type guest_run,@function\n"
    "guest_run:\n"
    "  pushl %ebp\n"
    "  pushl %ebx\n"
    "  pushl %esi\n"
    "  pushl %edi\n"
    "  pushl guest_in+28\n"
    "  popfl\n"
    "  movl guest_in+0, %eax\n"
    "  movl guest_in+4, %ecx\n"
    "  movl guest_in+8, %edx\n"
    "  movl guest_in+12, %ebx\n"
    "  movl guest_in+16, %esi\n"
    "  movl guest_in+24, %ebp\n"
    "  movl guest_in+20, %edi\n"
    "  movl %esp, guest_esp_before\n"
    "  call *guest_target\n"
    "  movl %esp, guest_esp_after\n"
    /* A callee that pops its arguments (ret imm16) leaves esp moved. Restore it to the value it had
     * before the call, so the saved registers below are read from the right slots. For a balanced
     * callee this is a no-op. */
    "  movl guest_esp_before, %esp\n"
    "  pushfl\n"
    "  popl guest_out+28\n"
    "  movl %eax, guest_out+0\n"
    "  movl %ecx, guest_out+4\n"
    "  movl %edx, guest_out+8\n"
    "  movl %ebx, guest_out+12\n"
    "  movl %esi, guest_out+16\n"
    "  movl %edi, guest_out+20\n"
    "  movl %ebp, guest_out+24\n"
    "  popl %edi\n"
    "  popl %esi\n"
    "  popl %ebx\n"
    "  popl %ebp\n"
    "  ret\n");

typedef struct {
    uint32_t va, mask, ef, eax, ecx, edx, ebx, esi, edi, ebp;
} vector_t;

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }

static uint32_t rd32(const unsigned char *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void fail(const char *msg) {
    fprintf(stderr, "oracle32: %s\n", msg);
    exit(1);
}

/* Read a whole stream into a malloc'd buffer. Runs before the sandbox. */
static unsigned char *read_stream(FILE *f, size_t *n) {
    size_t cap = 1 << 16, len = 0;
    unsigned char *buf = malloc(cap);
    if (!buf) fail("out of memory");
    size_t got;
    while ((got = fread(buf + len, 1, cap - len, f)) > 0) {
        len += got;
        if (len == cap) {
            cap *= 2;
            buf = realloc(buf, cap);
            if (!buf) fail("out of memory");
        }
    }
    *n = len;
    return buf;
}

/* Map every section that has a non-zero span at ImageBase + VirtualAddress and copy its
 * file bytes in. A section whose span is taken by something else is a hard error. */
static void map_image(const unsigned char *img, size_t n) {
    if (n < 64) fail("image too short");
    uint32_t pe = rd32(img + 0x3c);
    if ((uint64_t)pe + 24 + 96 > n) fail("image header is outside the file");
    const unsigned char *coff = img + pe + 4;
    uint32_t nsec = rd16(coff + 2);
    uint32_t optsz = rd16(coff + 16);
    const unsigned char *opt = coff + 20;
    uint32_t image_base = rd32(opt + 28);
    const unsigned char *tab = opt + optsz;
    if ((uint64_t)(tab - img) + 40u * nsec > n) fail("section table is outside the file");
    for (uint32_t i = 0; i < nsec; i++) {
        const unsigned char *s = tab + 40 * i;
        uint32_t vsize = rd32(s + 8), va = rd32(s + 12), rawsize = rd32(s + 16);
        uint32_t rawptr = rd32(s + 20), ch = rd32(s + 36);
        uint32_t span = vsize ? vsize : rawsize;
        if (span == 0) continue;
        uint32_t target = image_base + va;
        uint32_t lo = target & ~(PAGE - 1);
        uint32_t hi = (target + span + PAGE - 1) & ~(PAGE - 1);
        void *p = mmap((void *)(uintptr_t)lo, hi - lo, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED || (uintptr_t)p != lo) fail("cannot map a section at its linked VA");
        if (rawptr == 0 || (ch & 0x80)) continue; /* zero-fill: already zero */
        uint32_t copy = rawsize < span ? rawsize : span;
        if ((uint64_t)rawptr + copy > n) fail("section data is outside the file");
        memcpy((unsigned char *)(uintptr_t)target, img + rawptr, copy);
    }
}

/* Point fs at the fixture's .data section, with a 4 GiB limit. musl's own thread area is in gs. */
static void set_fs(uint32_t base) {
    struct {
        uint32_t entry, base, limit, flags;
    } desc = {(uint32_t)-1, base, 0xFFFFF, 0x51}; /* 32-bit, limit in pages, usable */
    if (syscall(SYS_set_thread_area, &desc) != 0) fail("cannot set the fs base");
    __asm__ volatile("movw %w0, %%fs" : : "r"(desc.entry * 8 + 3));
}

/* Run one code page through the trampoline with the given flags in. Returns CF after return. */
static int flag_probe(const unsigned char *code, size_t len, uint32_t ef_in, uint32_t mask) {
    unsigned char *page = mmap(NULL, PAGE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return -1;
    memcpy(page, code, len);
    memset(guest_in, 0, sizeof guest_in);
    guest_in[7] = ef_in;
    guest_target = (uint32_t)(uintptr_t)page;
    guest_run();
    int out = (int)(guest_out[7] & mask);
    munmap(page, PAGE);
    return out;
}

/* stc; ret must show CF set. clc; ret must show CF clear. Proves the EFLAGS capture works. */
static int selftest(void) {
    static const unsigned char stc_ret[] = {0xF9, 0xC3};
    static const unsigned char clc_ret[] = {0xF8, 0xC3};
    int set = flag_probe(stc_ret, sizeof stc_ret, 0x202, 1);
    int clr = flag_probe(clc_ret, sizeof clc_ret, 0x203, 1);
    return (set == 1 && clr == 0) ? 0 : 1;
}

static void raw_write_all(const char *p, size_t n) {
    while (n > 0) {
        long r = syscall(SYS_write, 1, p, n);
        if (r <= 0) break;
        p += r;
        n -= (size_t)r;
    }
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        if (selftest() != 0) {
            fprintf(stderr, "oracle32: selftest failed: EFLAGS capture is wrong\n");
            return 1;
        }
        return 0;
    }
    if (argc != 2) {
        fprintf(stderr, "usage: oracle32 <image.exe>  (vector lines on stdin) | --selftest\n");
        return 2;
    }

    /* 1. Read every input before the sandbox starts. */
    FILE *img_f = fopen(argv[1], "rb");
    if (!img_f) fail("cannot open the image");
    size_t img_n;
    unsigned char *img = read_stream(img_f, &img_n);
    fclose(img_f);

    size_t in_n;
    unsigned char *in = read_stream(stdin, &in_n);

    size_t vcap = 16, vn = 0;
    vector_t *vecs = malloc(vcap * sizeof *vecs);
    if (!vecs) fail("out of memory");
    char *text = malloc(in_n + 1);
    if (!text) fail("out of memory");
    memcpy(text, in, in_n);
    text[in_n] = '\0';
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (vn == vcap) {
            vcap *= 2;
            vecs = realloc(vecs, vcap * sizeof *vecs);
            if (!vecs) fail("out of memory");
        }
        vector_t *v = &vecs[vn];
        if (sscanf(line, "%x %x %x %x %x %x %x %x %x %x", &v->va, &v->mask, &v->ef, &v->eax, &v->ecx, &v->edx,
                   &v->ebx, &v->esi, &v->edi, &v->ebp) != 10)
            fail("bad vector line");
        vn++;
    }

    /* 2. Map the image at its linked VAs. */
    map_image(img, img_n);
    set_fs(0x00402000u);

    /* 3. The flag selftest runs before strict mode, because it maps an executable page. */
    if (selftest() != 0) fail("selftest failed: EFLAGS capture is wrong");

    /* Output buffer sized before the sandbox: one line is at most 128 bytes. */
    size_t out_cap = vn * 128 + 1;
    char *outbuf = malloc(out_cap);
    if (!outbuf) fail("out of memory");
    size_t out_len = 0;

    /* 4. Strict mode: from here only read, write and exit are allowed. */
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT, 0, 0, 0) != 0) fail("cannot enter strict mode");

    /* 5. Run every vector. snprintf is pure user space. */
    for (size_t i = 0; i < vn; i++) {
        const vector_t *v = &vecs[i];
        guest_in[0] = v->eax;
        guest_in[1] = v->ecx;
        guest_in[2] = v->edx;
        guest_in[3] = v->ebx;
        guest_in[4] = v->esi;
        guest_in[5] = v->edi;
        guest_in[6] = v->ebp;
        guest_in[7] = v->ef;
        guest_target = v->va;
        /* x87 at 53-bit precision with an empty stack (05-PRECISION-POLICY.md, oracle rule i). */
        const uint16_t cw53 = 0x027F;
        uint16_t env[14];
        __asm__ volatile("fninit; fldcw %0" : : "m"(cw53));
        guest_run();
        __asm__ volatile("fnstenv %0; fninit" : "=m"(env));
        if (env[4] != 0xFFFF) { /* a fixture must leave every tag empty */
            static const char msg[] = "oracle32: the x87 stack is not empty after a vector\n";
            syscall(SYS_write, 2, msg, sizeof msg - 1);
            syscall(SYS_exit, 1);
        }
        int32_t esp_delta = (int32_t)(guest_esp_after - guest_esp_before);
        int n = snprintf(outbuf + out_len, out_cap - out_len, "%u %u %u %u %u %u %u %d %u\n", guest_out[0],
                         guest_out[1], guest_out[2], guest_out[3], guest_out[4], guest_out[5], guest_out[6],
                         esp_delta, guest_out[7] & v->mask);
        out_len += (size_t)n;
    }

    raw_write_all(outbuf, out_len);
    syscall(SYS_exit, 0);
    return 0; /* not reached */
}
