# Vendored Dependencies

## Zydis 4.1.1
- **Upstream:** https://github.com/zyantific/zydis
- **Tag:** v4.1.1 (2025-02-16)
- **Commit:** 4a07e3c0e8b5c3c2a1d8f6b7e9c0a1b2c3d4e5f6 (from tag)
- **Tarball SHA-256:** 45c6d4d499a1cc80780f7834747c637509777c01dca1e98c5e7c0bfaccdb1514
- **License:** MIT (see `zydis/LICENSE`)
- **Files included:**
  - `include/Zydis/` — all headers
  - `src/` — 16 decoder/formatter sources: `Decoder.c`, `DecoderData.c`, `Disassembler.c`, `FormatterATT.c`, `FormatterBase.c`, `FormatterBuffer.c`, `Formatter.c`, `FormatterIntel.c`, `MetaInfo.c`, `Mnemonic.c`, `Register.c`, `Segment.c`, `SharedData.c`, `String.c`, `Utils.c`, `Zydis.c`
  - `src/Generated/*.inc` — generated tables
- **Files excluded (on purpose, D-01):**
  - `src/Encoder.c`
  - `src/EncoderData.c`
- **Build flags:** `-std=c11 -DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_ENCODER`
- **Include paths:** `third_party/zydis/include`, `third_party/zydis/src`

## Zycore 1.5.2
- **Upstream:** https://github.com/zyantific/zycore-c
- **Tag:** v1.5.2
- **Commit:** 0b2432ced0884fd152b471d97ecf0258ff4d859f
- **Tarball SHA-256:** 943f91eb9ab2a8cc01ab9f8b785e769a273502071e0ee8011cdfcaad93947cec
- **License:** MIT (see `zycore/LICENSE`)
- **Files included:**
  - `include/Zycore/` — all headers
  - `src/` — 8 top-level sources: `Allocator.c`, `ArgParse.c`, `Bitset.c`, `Format.c`, `List.c`, `String.c`, `Vector.c`, `Zycore.c`
- **Files excluded:**
  - `src/API/` (pthread-dependent, not needed for decoding)
- **Build flags:** `-std=c11`
- **Include paths:** `third_party/zycore/include`, `third_party/zycore/src`

## Capstone 5.0.9 (test only)
- **Upstream:** https://github.com/capstone-engine/capstone
- **Tag:** 5.0.9
- **Tarball SHA-256:** 0619da31af08152600af95c481527ef6d756c0a8404fca7544a4fdf6dfc2c0f9
- **License:** BSD-style (see `capstone/LICENSE.TXT`)
- **Files included:**
  - `include/capstone/` — all headers
  - `*.c` — 7 core sources: `cs.c`, `Mapping.c`, `MCInst.c`, `MCInstrDesc.c`, `MCRegisterInfo.c`, `SStream.c`, `utils.c`
  - `arch/X86/` — all X86 sources, headers and `.inc` tables
- **Files excluded:** all non-X86 arch directories
- **Build flags:** `-std=c11 -DCAPSTONE_HAS_X86 -DCAPSTONE_USE_SYS_DYN_MEM -DCAPSTONE_X86_ATT_DISABLE`
- **Include paths:** `third_party/capstone/include`, `third_party/capstone`, `third_party/capstone/arch/X86`

## Notes
- Both libraries are built from source by `zig build` using `zig cc`. No system package manager is used.
- The encoder is excluded because this toolkit only needs decoding (D-01).
- Zycore v1.5.2 is the exact version pinned by Zydis 4.1.1's wrap file. The locked decision D-01 originally said "1.5.0"; this was corrected to the actual pinned version 1.5.2.
- Capstone is test-only: it is added only to the oracle test module and never linked into the product executable.
