#include <capstone/capstone.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/// Output record for the oracle.
/// Each record holds address, length, decodability (1 = decoded, 0 = .byte), and mnemonic.
typedef struct {
    uint32_t address;
    uint32_t length;
    uint32_t decodable;
    char mnemonic[32];
} OracleRecord;

/// Decode a buffer using Capstone with SKIPDATA enabled.
/// @param buf      Input buffer
/// @param len      Buffer length
/// @param va       Virtual address of the first byte
/// @param out      Output array (must have capacity >= cap)
/// @param cap      Maximum number of records to write
/// @return         Number of records written (may be less than cap if end of buffer reached)
size_t oracle_decode(const uint8_t *buf, size_t len, uint32_t va, OracleRecord *out, size_t cap) {
    csh handle;
    cs_insn *insn = NULL;
    size_t count = 0;
    size_t written = 0;

    if (cs_open(CS_ARCH_X86, CS_MODE_32, &handle) != CS_ERR_OK) {
        return 0;
    }

    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);

    count = cs_disasm(handle, buf, len, (uint64_t)va, 0, &insn);

    for (size_t i = 0; i < count && written < cap; i++) {
        const cs_insn *ci = &insn[i];
        OracleRecord *rec = &out[written];

        rec->address = (uint32_t)ci->address;
        rec->length = (uint32_t)ci->size;

        // SKIPDATA: undecodable bytes appear as ".byte" mnemonic
        if (strcmp(ci->mnemonic, ".byte") == 0) {
            rec->decodable = 0;
        } else {
            rec->decodable = 1;
        }

        // Copy mnemonic, ensure NUL-termination within 32 bytes
        size_t mlen = strlen(ci->mnemonic);
        if (mlen >= sizeof(rec->mnemonic)) {
            mlen = sizeof(rec->mnemonic) - 1;
        }
        memcpy(rec->mnemonic, ci->mnemonic, mlen);
        rec->mnemonic[mlen] = '\0';

        written++;
    }

    cs_free(insn, count);
    cs_close(&handle);

    return written;
}

/// Batch decode a buffer using Capstone with SKIPDATA enabled.
/// Decodes the entire buffer and fills the output array with all instructions.
/// When cap is 0, counts the records without writing any and returns the total
/// (caller passes an array of size >= the returned count on the second pass).
/// @param buf      Input buffer
/// @param len      Buffer length
/// @param va       Virtual address of the first byte
/// @param out      Output array (must have capacity >= cap)
/// @param cap      Maximum number of records to write
/// @return         Number of records written (or total count when cap == 0)
size_t oracle_decode_batch(const uint8_t *buf, size_t len, uint32_t va, OracleRecord *out, size_t cap) {
    csh handle;
    cs_insn *insn = NULL;
    size_t count = 0;
    size_t written = 0;

    if (cs_open(CS_ARCH_X86, CS_MODE_32, &handle) != CS_ERR_OK) {
        return 0;
    }

    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_option(handle, CS_OPT_SKIPDATA, CS_OPT_ON);

    count = cs_disasm(handle, buf, len, (uint64_t)va, 0, &insn);

    if (cap == 0) {
        cs_free(insn, count);
        cs_close(&handle);
        return count;
    }

    for (size_t i = 0; i < count && written < cap; i++) {
        const cs_insn *ci = &insn[i];
        OracleRecord *rec = &out[written];

        rec->address = (uint32_t)ci->address;
        rec->length = (uint32_t)ci->size;

        // SKIPDATA: undecodable bytes appear as ".byte" mnemonic
        if (strcmp(ci->mnemonic, ".byte") == 0) {
            rec->decodable = 0;
        } else {
            rec->decodable = 1;
        }

        // Copy mnemonic, ensure NUL-termination within 32 bytes
        size_t mlen = strlen(ci->mnemonic);
        if (mlen >= sizeof(rec->mnemonic)) {
            mlen = sizeof(rec->mnemonic) - 1;
        }
        memcpy(rec->mnemonic, ci->mnemonic, mlen);
        rec->mnemonic[mlen] = '\0';

        written++;
    }

    cs_free(insn, count);
    cs_close(&handle);

    return written;
}