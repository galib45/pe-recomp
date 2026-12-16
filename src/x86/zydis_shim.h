#ifndef PE_RECOMP_ZYDIS_SHIM_H
#define PE_RECOMP_ZYDIS_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Flat instruction info struct returned to Zig.
/// Total size: 196 bytes (verified by static assertion in zydis_shim.c).
typedef struct pe_insn {
    uint32_t status;                   ///< Zydis status (0 = success, NO_MORE_DATA, DECODING_ERROR, etc.)
    uint32_t length;                   ///< Instruction length in bytes
    uint32_t operand_count_visible;    ///< Number of visible (explicit) operands
    char mnemonic[32];                 ///< Instruction mnemonic (e.g., "mov", "fld", "addps")
    char isa_name[24];                 ///< ISA set name (e.g., "X87", "SSE", "SSE2", "I86")
    char category_name[32];            ///< Category name (e.g., "X87_ALU", "LOGICAL", "CALL")
    char text[96];                     ///< Full formatted instruction text (Intel syntax)
} pe_insn;

/// Decode one instruction from the given buffer.
/// @param buf Pointer to instruction bytes
/// @param len Number of bytes available in buf
/// @param va Virtual address of the instruction (for RIP-relative and branch formatting)
/// @param out Output struct, always written (status field always set)
/// @return 1 on success (ZYAN_SUCCESS), 0 on failure (status contains error code)
///         len == 0 gives NO_MORE_DATA without calling Zydis.
int pe_decode_one(const uint8_t *buf, size_t len, uint32_t va, pe_insn *out);

#ifdef __cplusplus
}
#endif

#endif // PE_RECOMP_ZYDIS_SHIM_H
