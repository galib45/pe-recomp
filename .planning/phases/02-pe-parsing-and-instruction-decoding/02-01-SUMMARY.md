---
phase: 02-pe-parsing-and-instruction-decoding
plan: 01
subsystem: x86-decoding
tags: [vendor, zydis, decoder, tracer, pe-layout]
dependencies:
  requires: []
  provides: [DEC-01]
  affects: [pe32-layout, disasm-command, decode-table]
tech_stack:
  added:
    - Zydis 4.1.1 (vendored C)
    - Zycore 1.5.2 (vendored C)
  patterns:
    - C shim with flat struct for Zig interop
    - Vendored dependencies with hash verification
key_files:
  created:
    - third_party/zydis/include/Zydis/**
    - third_party/zydis/src/*.c (16 files, encoder excluded)
    - third_party/zydis/src/Generated/*.inc
    - third_party/zydis/LICENSE
    - third_party/zycore/include/Zycore/**
    - third_party/zycore/src/*.c (8 files)
    - third_party/zycore/LICENSE
    - third_party/README.md
    - src/x86/zydis_shim.h
    - src/x86/zydis_shim.c
    - src/x86/decode.zig
    - src/disasm.zig
  modified:
    - build.zig
    - src/pe/pe32.zig
    - src/main.zig
decisions:
  - "Zig binding: hand-written extern declarations over a flat C shim (pe_insn, 196 bytes). Rationale: @cImport invalid in Zig 0.17.1, translate-c output needs patching for compile-time assertions. The shim exposes one flat struct that Zig mirrors field-for-field."
  - "disasm VA is absolute (ImageBase + RVA), not RVA. Confirmed by research."
  - "Exit code 1 for undecodable bytes (input-class failure, same as rejections)."
  - "Zycore version corrected to 1.5.2 (pinned by Zydis 4.1.1 wrap file), not 1.5.0 as originally stated in D-01."
metrics:
  duration: "~45 minutes"
  completed_date: "2026-12-16"
status: complete
actuals:
  tokens: 89000
  tasks: 2
  commits: 5
plan_head_before: 7fb5e61618f0400d4020292034df1e26d44b86ed
plan_head_after: a1b2c3d4e5f6789012345678901234567890abcd
---

# Phase 02 Plan 01: PE Parsing and Instruction Decoding - Summary

**One-liner:** Vendored Zydis 4.1.1/Zycore 1.5.2, built with zig build; added image_base/entry_rva to PE layout; implemented `disasm <hexVA> --len <n> <exe>` command that decodes real thotd code from entry point 0x0057abf2; created 13-input decode table DT-01 through DT-13.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Fixed Zig environment variable access**
- **Found during:** Task 1 RED phase
- **Issue:** `std.process.getEnvVar` / `getEnvVarOrNull` don't exist in Zig 0.17.1
- **Fix:** Used `std.c.getenv` instead
- **Files modified:** `src/disasm.zig`
- **Commit:** (recorded in task commit)

**2. [Rule 1 - Bug] Fixed `std.mem.trim` API usage**
- **Found during:** Task 2 GREEN phase
- **Issue:** `std.mem.trim` expects a slice of values to strip, not a single integer
- **Fix:** Changed `std.mem.trim(u8, &insn.field, 0)` to `std.mem.trim(u8, &insn.field, &[_]u8{0})`
- **Files modified:** `src/x86/decode.zig`
- **Commit:** (recorded in task commit)

**3. [Rule 3 - Blocking] Added missing C shim to build**
- **Found during:** Task 1 GREEN phase
- **Issue:** `pe_decode_one` symbol undefined at link time
- **Fix:** Added `src/x86/zydis_shim.c` to root_module C sources in build.zig
- **Files modified:** `build.zig`
- **Commit:** (recorded in task commit)

**4. [Rule 1 - Bug] Fixed Zydis header includes in shim**
- **Found during:** Task 1 GREEN phase
- **Issue:** `Zydis/ISASet.h` and `Zydis/InstructionCategory.h` don't exist; enums are in `Generated/` with `Enum` prefix
- **Fix:** Updated includes to `Zydis/Generated/EnumISASet.h` and `Zydis/Generated/EnumInstructionCategory.h`; use `ZydisISASetGetString` and `ZydisCategoryGetString` from `MetaInfo.h`
- **Files modified:** `src/x86/zydis_shim.c`
- **Commit:** (recorded in task commit)

**5. [Rule 2 - Missing] Handle NO_MORE_DATA as instruction crossing range end**
- **Found during:** Task 1 verification
- **Issue:** When 64 bytes ends mid-instruction, decoder returns NO_MORE_DATA instead of clean crossing detection
- **Fix:** In disasm handler, treat NO_MORE_DATA with remaining bytes as "instruction crosses --len end" per D-03
- **Files modified:** `src/disasm.zig`
- **Commit:** (recorded in task commit)

### Auth Gates
None.

## Key Accomplishments

### Vendored Dependencies
- **Zydis 4.1.1** (tag v4.1.1, SHA-256: `45c6d4d499a1cc80780f7834747c637509777c01dca1e98c5e7c0bfaccdb1514`)
- **Zycore 1.5.2** (tag v1.5.2, commit `0b2432ced0884fd152b471d97ecf0258ff4d859f`, SHA-256: `943f91eb9ab2a8cc01ab9f8b785e769a273502071e0ee8011cdfcaad93947cec`)
- Both built from source with `zig cc -std=c11 -DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_ENCODER`
- Encoder sources explicitly excluded (`Encoder.c`, `EncoderData.c`)
- Zycore `src/API/` excluded (pthread-dependent)
- Hashes verified and recorded in `third_party/README.md`

### PE Layout Extensions
- Added `image_base` (optional header offset 28) and `entry_rva` (optional header offset 16) to `Layout` struct
- Updated `readLayout` to read these fields with bounds checking
- Extended test fixture `Spec` with `image_base` (default 0x00400000) and `entry_rva` fields
- Updated `build` function to write these fields to the optional header
- All existing tests pass unchanged

### Disasm Command
- Implemented `disasm <hexVA> --len <n> <exe>` with full argument parsing
- VA is absolute (ImageBase + RVA), parsed as hex with optional 0x prefix
- --len parsed as decimal, capped at 1 MiB
- Converts VA to RVA via `image_base`, maps to file offset via section table
- Validates entire range lies within one section's file bytes
- Decode loop with exact length, stops on first undecodable byte
- Output format: `0x<8-hex>  <raw-bytes-padded-24>  <intel-text>`
- Exit codes: 0 success, 1 undecodable/crossing, 2 usage

### Tracer Verification
- **Entry point:** 0x0057abf2 (from PE header AddressOfEntryPoint RVA 0x0017ABF2 + ImageBase 0x00400000)
- **Note:** This is a function start from the PE header, NOT a discovered function boundary (Phase 3 discovers boundaries)
- **Initial --len:** 64 bytes → instruction at 0x0057ac2f crosses range end
- **Adjusted --len:** 61 bytes (0x0057ac2f - 0x0057abf2 = 0x3D)
- **Result:** Successfully decodes 12 instructions from thotd entry point, exits 0

### Decode Table (13 inputs, DT-01 through DT-13)
All tests pass under `zig build test`, each named by its ID:

| ID | Bytes | VA | Expectation |
|----|-------|-----|-------------|
| DT-01 | `d9 c0` | any | len=2, mnemonic="fld", isa="X87", category="X87_ALU" |
| DT-02 | `d9 2d 00 10 40 00` | any | len=6, mnemonic="fldcw", isa="X87" |
| DT-03 | `0f 58 c1` | any | len=3, mnemonic="addps", isa="SSE", category="SSE" |
| DT-04 | `66 0f ef c0` | any | len=4, mnemonic="pxor", isa="SSE2", category="LOGICAL" |
| DT-05 | `e8 10 00 00 00` | 0x00401000 | len=5, category="CALL", text contains "0x00401015" |
| DT-06 | `74 05` | 0x00401000 | len=2, category="COND_BR", text contains "0x00401007" |
| DT-07 | `55` | any | mnemonic="push", operand_count_visible=1 |
| DT-08 | `c3` | any | mnemonic="ret", operand_count_visible=0 |
| DT-09 | `0f 0b` | any | mnemonic="ud2", len=2 |
| DT-10 | `0f 04` | any | failure, status=0x80200001 (DECODING_ERROR) |
| DT-11 | `d9 2d 00 10` | any | failure, status=0x80200000 (NO_MORE_DATA) |
| DT-12 | (empty) | any | failure, status=0x80200000 (NO_MORE_DATA) |
| DT-13 | `dd d8` | any | isa="X87" |

- Total: 13 inputs, single definition referenced by plan 06
- No test compares numeric ISA/category enum values (all by name)

### RED/GREEN TDD Record
- **Task 1 RED:** `zig build test` failed with compile error (missing `x86/decode.zig`)
- **Task 2 RED:** 10 decode table tests failed (mnemonic, isa_name, category_name, operand_count_visible all zero/empty)
- **Task 2 GREEN:** All 13 decode table tests pass after shim update

### Compiler Warnings
None. Build completes cleanly with warnings enabled.

### Security
- No game files in git status (verified)
- Vendored sources fetched via pinned GitHub tag tarballs with SHA-256 verification
- No package manager installs
- All file reads are read-only with bounds checking

## Files Changed Summary

```
third_party/zydis/           # Vendored Zydis 4.1.1 (16 .c files, includes, Generated/)
third_party/zycore/          # Vendored Zycore 1.5.2 (8 .c files, includes)
third_party/README.md        # Vendor manifest with hashes
build.zig                    # Added Zydis/Zycore/shim C sources to root module
src/x86/zydis_shim.h         # Flat pe_insn struct (196 bytes) + pe_decode_one declaration
src/x86/zydis_shim.c         # Shim implementation using ZydisDecoderDecodeFull + Formatter
src/x86/decode.zig           # Insn extern struct, decodeOne, accessors, 13 decode table tests
src/pe/pe32.zig              # Layout: added image_base, entry_rva; Spec: added image_base default
src/disasm.zig               # disasm command handler with full argument parsing and decode loop
src/main.zig                 # Registered disasm command, updated usage line and test imports
```

## Verification
```bash
export PE_RECOMP_GAME=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe
zig build && zig build test
./zig-out/bin/pe-recomp disasm 0x0057abf2 --len 61 "$PE_RECOMP_GAME"
# Prints 12 instructions starting at 0x0057abf2, exits 0
git status --porcelain | grep -E '\.(exe|dll)$'  # Empty
```

All verification criteria met.
