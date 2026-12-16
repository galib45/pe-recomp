#include "zydis_shim.h"
#include <Zydis/Decoder.h>
#include <Zydis/Formatter.h>
#include <Zydis/Mnemonic.h>
#include <Zydis/Register.h>
#include <Zydis/MetaInfo.h>
#include <string.h>

/* Verify the struct is exactly 196 bytes. */
static_assert(sizeof(struct pe_insn) == 196, "pe_insn must be 196 bytes");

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

    /* Format the instruction text. */
    ZydisFormatterFormatInstruction(&g_formatter, &ins, ops, ins.operand_count,
                                     out->text, sizeof(out->text), va, NULL);

    return 1;
}
