#ifndef PE_RECOMP_ZYDIS_SHIM_H
#define PE_RECOMP_ZYDIS_SHIM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Maximum operands exported per instruction. Must equal ZYDIS_MAX_OPERAND_COUNT
/// (checked by static_assert in zydis_shim.c).
#define PE_MAX_OPERANDS 10

/// One decoded operand, scalars only. Fields not used by the operand type are zero,
/// except gpr_index, which is 0xFF unless the operand is one of EAX..EDI.
typedef struct pe_operand {
    uint32_t type;             ///< Zydis operand type (ZYDIS_OPERAND_TYPE_*)
    uint32_t reg;              ///< Zydis register value (register operands)
    uint32_t mem_base;         ///< Zydis register value, memory base (ZYDIS_REGISTER_NONE if absent)
    uint32_t mem_index;        ///< Zydis register value, memory index (ZYDIS_REGISTER_NONE if absent)
    uint32_t mem_scale;        ///< Memory scale factor (1, 2, 4 or 8 when an index is used)
    int64_t mem_disp;          ///< Memory displacement, valid when mem_has_disp is set
    uint32_t mem_has_disp;     ///< Nonzero when the memory operand carries a displacement
    uint64_t imm;              ///< Immediate value (immediate operands)
    uint32_t imm_is_relative;  ///< Nonzero when the immediate is a relative offset
    uint32_t size_bits;        ///< Logical operand size in bits
    uint32_t actions;          ///< Zydis operand actions mask (read, write, conditional write, ...)
    uint32_t gpr_index;        ///< 0..7 for EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI; 0xFF otherwise
    uint32_t mem_segment;      ///< Zydis register value of the memory segment (memory operands; 0 otherwise)
} pe_operand;

/// Flat instruction info struct returned to Zig.
/// Size is checked by a static assertion in zydis_shim.c; the Zig mirror tests the same number.
typedef struct pe_insn {
    uint32_t status;                   ///< Zydis status (0 = success, NO_MORE_DATA, DECODING_ERROR, etc.)
    uint32_t length;                   ///< Instruction length in bytes
    uint32_t operand_count_visible;    ///< Number of visible (explicit) operands
    char mnemonic[32];                 ///< Instruction mnemonic (e.g., "mov", "fld", "addps")
    char isa_name[24];                 ///< ISA set name (e.g., "X87", "SSE", "SSE2", "I86")
    char category_name[32];            ///< Category name (e.g., "X87_ALU", "LOGICAL", "CALL")
    char text[96];                     ///< Full formatted instruction text (Intel syntax)
    uint32_t operand_count;            ///< Total operands including hidden ones (ins.operand_count)
    uint32_t has_branch_target;        ///< Nonzero when the first operand is a relative immediate
    uint32_t branch_target;            ///< Absolute target VA (low 32 bits) when has_branch_target is set
    pe_operand ops[PE_MAX_OPERANDS];   ///< Operands 0 .. operand_count-1
    uint64_t attributes;               ///< Zydis ZYDIS_ATTRIB_* bits (prefix, segment and address-size flags)
    uint32_t operand_width;            ///< Zydis operand width in bits (default operand size)
    uint32_t address_width;            ///< Zydis address width in bits (32, or 16 under a 0x67 prefix)
    uint32_t cpu_tested;               ///< Zydis accessed flags: tested (ZYDIS_CPUFLAG_* bit positions)
    uint32_t cpu_modified;             ///< Zydis accessed flags: modified (written, defined or not)
    uint32_t cpu_set0;                 ///< Zydis accessed flags: set to 0
    uint32_t cpu_set1;                 ///< Zydis accessed flags: set to 1
    uint32_t cpu_undefined;            ///< Zydis accessed flags: left undefined by the instruction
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
