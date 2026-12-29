/* pe_recomp_setjmp.c: guest setjmp/longjmp for whole-program output (config `[setjmp]`).
 *
 * `lift --all` copies this file into the output folder when the config has a `[setjmp]` table. Build
 * it with the units and pe_recomp_rt.c. It needs no include path.
 *
 * The lifted code keeps the guest registers in globals but runs on the host stack, so a guest longjmp
 * must also unwind the host stack. Every direct call to the guest setjmp has a landing pad in the lifted
 * function (src/lift/setjmp.zig):
 *
 *     head = pe_recomp_sj_save();              at the function's entry
 *     pe_recomp_sj_push(frame, return VA);     at the call, registers already in the globals
 *     if (_setjmp(frame->jb) == 0) sub_<setjmp>();
 *     ...reload the registers and flags from the globals, go on after the call...
 *     pe_recomp_sj_restore(head);              on every return path
 *
 * The bodies of the guest's setjmp and longjmp are replaced by calls to the convention's pair below.
 * setjmp fills the guest buffer; longjmp puts the buffer's registers back in the globals and jumps to
 * the frame whose guest esp and return VA are the buffer's. Both values come from the buffer, so a guest
 * that copies a jmp_buf (to nest handlers) resumes at the right call.
 *
 * A buffer filled through an indirect call or a tail jump to setjmp has no landing pad. A longjmp to it,
 * or to a function that has returned, is reported and aborts: there is no host frame to resume.
 */
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* recomp_types.h globals; declared here so the file builds with no -I (see pe_recomp_rt.c). */
extern uint32_t g_eax, g_ecx, g_edx, g_ebx, g_esp, g_ebp, g_esi, g_edi;
extern uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf;
extern uint32_t g_cur_func;
extern ptrdiff_t g_mem_base;
/* Weak: a host with no simulated TIB does not define it, and the SEH chain is then left alone. */
extern uint32_t g_fs_base __attribute__((weak));

/* One landing pad. The lifted function owns the storage: src/lift/setjmp.zig allocates frame_bytes. */
struct pe_recomp_sj_frame {
    jmp_buf jb; /* first: the lifted code passes the frame's address to _setjmp */
    struct pe_recomp_sj_frame *prev;
    uint32_t esp; /* guest esp after the setjmp call returns */
    uint32_t ret; /* guest VA of the instruction after the call */
};
_Static_assert(sizeof(struct pe_recomp_sj_frame) <= 1024, "frame_bytes in src/lift/setjmp.zig is too small");
_Static_assert(_Alignof(struct pe_recomp_sj_frame) <= 16, "the lifted code aligns a frame to 16");

static _Thread_local struct pe_recomp_sj_frame *frames; /* newest first */

void *pe_recomp_sj_save(void) { return frames; }

void pe_recomp_sj_restore(void *head) { frames = head; }

/* Called with the return address already pushed. A call site that runs again reuses its frame. */
void pe_recomp_sj_push(struct pe_recomp_sj_frame *f, uint32_t ret) {
    struct pe_recomp_sj_frame **p;
    for (p = &frames; *p != NULL; p = &(*p)->prev) {
        if (*p == f) {
            *p = f->prev;
            break;
        }
    }
    f->esp = g_esp + 4;
    f->ret = ret;
    f->prev = frames;
    frames = f;
}

static uint32_t rd32(uint32_t va) {
    uint32_t v;
    memcpy(&v, (const void *)((uintptr_t)va + (uintptr_t)g_mem_base), sizeof v);
    return v;
}

static void wr32(uint32_t va, uint32_t v) {
    memcpy((void *)((uintptr_t)va + (uintptr_t)g_mem_base), &v, sizeof v);
}

/* Publish a status word the way a lifted `ret` does (FK_EFLAGS). */
static void set_flags(uint32_t word) {
    g_flag_k = 8;
    g_flag_a = word;
    g_flag_b = 0;
    g_flag_cf = word & 1u;
}

static int has_seh_chain(void) { return &g_fs_base != NULL && g_fs_base != 0; }

/* Resume at the landing pad that owns (esp, ret). The guest registers are already in the globals. */
static _Noreturn void resume(uint32_t buf, uint32_t esp, uint32_t ret) {
    struct pe_recomp_sj_frame *f;
    for (f = frames; f != NULL; f = f->prev) {
        if (f->esp == esp && f->ret == ret) {
            frames = f; /* the newer frames are unwound */
            longjmp(f->jb, 1);
        }
    }
    fprintf(stderr, "pe_recomp_longjmp: no live setjmp frame for buffer 0x%08X (esp 0x%08X, return 0x%08X) from 0x%08X\n",
            (unsigned)buf, (unsigned)esp, (unsigned)ret, (unsigned)g_cur_func);
    abort();
}

/* ---- convention "watcom": Watcom C/C++ 32-bit, register calls ----
 * setjmp: eax = buffer. longjmp: eax = buffer, edx = value. Buffer:
 *   +00 ebx  +04 ecx  +08 edx  +0C esi  +10 edi  +14 ebp  +18 return address  +1C esp after the return
 *   +20 es  +22 ds  +24 cs  +26 fs  +28 gs  +2A ss (words)  +2C fs:[0], the SEH chain head
 * The segment registers are flat in lifted code: setjmp stores the flat selectors, longjmp ignores them. */

void pe_recomp_watcom_setjmp(void) {
    uint32_t buf = g_eax;
    uint32_t ret = rd32(g_esp);
    g_esp += 4;
    wr32(buf + 0x00, g_ebx);
    wr32(buf + 0x04, g_ecx);
    wr32(buf + 0x08, g_edx);
    wr32(buf + 0x0C, g_esi);
    wr32(buf + 0x10, g_edi);
    wr32(buf + 0x14, g_ebp);
    wr32(buf + 0x18, ret);
    wr32(buf + 0x1C, g_esp);
    wr32(buf + 0x20, 0x002B002Bu); /* ds:es */
    wr32(buf + 0x24, 0x00530023u); /* fs:cs */
    wr32(buf + 0x28, 0x002B002Bu); /* ss:gs */
    wr32(buf + 0x2C, has_seh_chain() ? rd32(g_fs_base) : 0xFFFFFFFFu);
    g_eax = 0;
    set_flags(0x246u); /* the routine ends in sub eax, eax */
}

/* The guest's routine calls RtlUnwind when fs:[0] changed since the setjmp. Here the chain head is put
 * back and the handlers in between are not called. */
_Noreturn void pe_recomp_watcom_longjmp(void) {
    uint32_t buf = g_eax;
    uint32_t val = g_edx;
    if (has_seh_chain()) wr32(g_fs_base, rd32(buf + 0x2C));
    g_ebx = rd32(buf + 0x00);
    g_ecx = rd32(buf + 0x04);
    g_edx = rd32(buf + 0x08);
    g_esi = rd32(buf + 0x0C);
    g_edi = rd32(buf + 0x10);
    g_ebp = rd32(buf + 0x14);
    g_esp = rd32(buf + 0x1C);
    g_eax = val != 0 ? val : 1;
    set_flags(0x202u);
    resume(buf, g_esp, rd32(buf + 0x18));
}
