#include "zydis_shim.h"
#include <Zydis/Decoder.h>
#include <Zydis/Formatter.h>
#include <Zydis/Mnemonic.h>
#include <Zydis/Register.h>
#include <Zydis/MetaInfo.h>
#include <Zydis/Utils.h>
#include <string.h>

/* Operand array must hold every operand Zydis can report. */
static_assert(PE_MAX_OPERANDS == ZYDIS_MAX_OPERAND_COUNT, "operand array size");

/* Verify the layout. The Zig mirror in src/x86/decode.zig tests the same numbers. */
static_assert(sizeof(pe_operand) == 72, "pe_operand must be 72 bytes");
static_assert(sizeof(struct pe_insn) == 968, "pe_insn must be 968 bytes");

/* Lazily-initialized decoder and formatter. Not thread-safe. */
static ZydisDecoder g_decoder;
static ZydisFormatter g_formatter;
static int g_initialized = 0;

static void init_once(void) {
    if (g_initialized) return;
    ZydisDecoderInit(&g_decoder, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisFormatterInit(&g_formatter, ZYDIS_FORMATTER_STYLE_INTEL);
    g_initialized = 1;
}

int pe_decode_one(const uint8_t *buf, size_t len, uint32_t va, pe_insn *out) {
    init_once();

    /* Zero the output struct first. */
    memset(out, 0, sizeof(*out));

    /* Empty buffer -> NO_MORE_DATA without calling Zydis. */
    if (len == 0) {
        out->status = ZYDIS_STATUS_NO_MORE_DATA;
        return 0;
    }

    ZydisDecodedInstruction ins;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus st = ZydisDecoderDecodeFull(&g_decoder, buf, len, &ins, ops);

    out->status = (uint32_t)st;

    if (!ZYAN_SUCCESS(st)) {
        return 0;
    }

    out->length = (uint32_t)ins.length;

    /* Prefix, segment and address-size attributes; widths; and the Zydis flag masks. */
    out->attributes = (uint64_t)ins.attributes;
    out->operand_width = (uint32_t)ins.operand_width;
    out->address_width = (uint32_t)ins.address_width;
    if (ins.cpu_flags != NULL) {
        out->cpu_tested = (uint32_t)ins.cpu_flags->tested;
        out->cpu_modified = (uint32_t)ins.cpu_flags->modified;
        out->cpu_set0 = (uint32_t)ins.cpu_flags->set_0;
        out->cpu_set1 = (uint32_t)ins.cpu_flags->set_1;
        out->cpu_undefined = (uint32_t)ins.cpu_flags->undefined;
    }

    /* Fill mnemonic. */
    const char *mnemonic = ZydisMnemonicGetString(ins.mnemonic);
    size_t mnemonic_len = strlen(mnemonic);
    if (mnemonic_len >= sizeof(out->mnemonic)) mnemonic_len = sizeof(out->mnemonic) - 1;
    memcpy(out->mnemonic, mnemonic, mnemonic_len);
    out->mnemonic[mnemonic_len] = '\0';

    /* Fill ISA set name. */
    const char *isa_name = ZydisISASetGetString(ins.meta.isa_set);
    size_t isa_len = strlen(isa_name);
    if (isa_len >= sizeof(out->isa_name)) isa_len = sizeof(out->isa_name) - 1;
    memcpy(out->isa_name, isa_name, isa_len);
    out->isa_name[isa_len] = '\0';

    /* Fill category name. */
    const char *category_name = ZydisCategoryGetString(ins.meta.category);
    size_t cat_len = strlen(category_name);
    if (cat_len >= sizeof(out->category_name)) cat_len = sizeof(out->category_name) - 1;
    memcpy(out->category_name, category_name, cat_len);
    out->category_name[cat_len] = '\0';

    /* Fill visible operand count. */
    out->operand_count_visible = ins.operand_count_visible;

    /* Export every operand as scalars. Only the fields matching the operand type are
       read from the Zydis union; the rest stay zero. */
    uint32_t n = ins.operand_count;
    if (n > PE_MAX_OPERANDS) n = PE_MAX_OPERANDS;
    out->operand_count = n;
    for (uint32_t i = 0; i < n; i++) {
        const ZydisDecodedOperand *src = &ops[i];
        pe_operand *dst = &out->ops[i];
        dst->type = (uint32_t)src->type;
        dst->size_bits = (uint32_t)src->size;
        dst->actions = (uint32_t)src->actions;
        dst->gpr_index = 0xFF;
        switch (src->type) {
        case ZYDIS_OPERAND_TYPE_REGISTER:
            dst->reg = (uint32_t)src->reg.value;
            if (src->reg.value >= ZYDIS_REGISTER_EAX && src->reg.value <= ZYDIS_REGISTER_EDI) {
                dst->gpr_index = (uint32_t)(src->reg.value - ZYDIS_REGISTER_EAX);
            }
            break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            dst->mem_base = (uint32_t)src->mem.base;
            dst->mem_index = (uint32_t)src->mem.index;
            dst->mem_scale = (uint32_t)src->mem.scale;
            dst->mem_has_disp = (uint32_t)src->mem.disp.has_displacement;
            dst->mem_disp = (int64_t)src->mem.disp.value;
            dst->mem_segment = (uint32_t)src->mem.segment;
            break;
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
            dst->imm = (uint64_t)src->imm.value.u;
            dst->imm_is_relative = (uint32_t)src->imm.is_relative;
            break;
        default:
            break;
        }
    }

    /* Absolute branch target for a relative immediate in the first operand (jmp, jcc, call). */
    if (ins.operand_count > 0 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
        ZyanU64 target = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &ops[0], va, &target))) {
            out->has_branch_target = 1;
            out->branch_target = (uint32_t)target;
        }
    }

    /* Format the instruction text. */
    ZydisFormatterFormatInstruction(&g_formatter, &ins, ops, ins.operand_count,
                                     out->text, sizeof(out->text), va, NULL);

    return 1;
}
