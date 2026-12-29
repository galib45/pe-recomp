/*
 * Compile-time check of the recomp32 interop types (Phase 4 plan 09).
 *
 * This file includes recomp_types.h from the thotd tree (the directory is given with -I through
 * PE_RECOMP_RECOMP32_DIR) and checks that the types the lifter declares in
 * src/lift/profile_recomp32.zig match the header. It is compiled only, never linked.
 */
#include <stddef.h>
#include <stdint.h>
#include "recomp_types.h"

/* g_mem_base is ptrdiff_t: i64 in the lifted IR on a 64-bit host. */
_Static_assert(sizeof(g_mem_base) == sizeof(ptrdiff_t), "g_mem_base must be ptrdiff_t");
/* The guest registers and g_cur_func are 32-bit: i32 in the lifted IR. */
_Static_assert(sizeof(g_eax) == 4, "guest registers are 32-bit");
_Static_assert(sizeof(g_cur_func) == 4, "g_cur_func is 32-bit");
_Static_assert(sizeof(g_fs_base) == 4, "g_fs_base is a 32-bit guest address");
/* A recompiled function is a void(void) pointer: the lifted functions are void() and musttail-able. */
_Static_assert(__builtin_types_compatible_p(recomp_func_t, void (*)(void)),
               "recomp_func_t must be void (*)(void)");

/* Take the addresses of the flag words and of g_cur_func, and call through recomp_func_t. */
uint32_t *interop_flag_a_addr(void) { return &g_flag_a; }
uint32_t *interop_cur_func_addr(void) { return &g_cur_func; }
void interop_call(recomp_func_t fn) { fn(); }
