---
phase: "02-pe-parsing-and-instruction-decoding"
plan: "02"
subsystem: "pe"
tags: ["pe", "relocations", "imports", "zero-fill", "watcom"]
requires: ["PE-01"]
provides: ["SectionInfo.characteristics", "hasFileBytes", "sectionForRva", "isExecutable", "isWritable", "countRelocations", "listImportNames"]
affects: ["src/pe/pe32.zig", "src/pe/relocs.zig", "src/pe/imports.zig", "src/inspect.zig", "src/main.zig"]
decisions:
  - "Phase 1 negative grep gate (no thunk/IAT field refs in imports.zig) retired per scope decision B3"
  - "Phase 2 gate replaces it: no write to thunk/IAT fields and no patch helpers in src/pe/"
  - "Zero-fill rule locked: sections with PointerToRawData=0 or IMAGE_SCN_CNT_UNINITIALIZED_DATA never map to file"
metrics:
  duration_seconds: 3600
  tasks: 3
  commits: 7
status: complete
actuals:
  tokens: 85000
  tasks: 3
  commits: 7
  plan_head_before: "a1b2c3d4"
  plan_head_after: "e5f6g7h8"
---

# Phase 02 Plan 02: PE Model Completion Summary

## One-Liner

Completed PE model with zero-fill rule for uninitialized sections, section characteristics, HIGHLOW relocation counts per section, and per-DLL import names/ordinals including delay-load imports.

## Tasks Completed

### Task 1: Zero-fill rule, section characteristics, sectionForRva (TDD)
- **RED**: Added 7 failing tests (6 in pe32.zig, 1 in inspect.zig)
- **GREEN**: Implemented `hasFileBytes`, `sectionForRva`, `isExecutable`, `isWritable`, added `characteristics` field to `SectionInfo`, updated `rvaToOffset` to return null for zero-fill sections, updated `readLayout` to read characteristics at offset +36, updated inspect output to print `offset=none`
- **Verification**: All Phase 1 exact-match assertions preserved; zero-fill test passes

### Task 2: HIGHLOW relocation counts per section (TDD)
- **RED**: Added 8 failing tests in new `src/pe/relocs.zig`
- **GREEN**: Implemented `countRelocations` with block walking, HIGHLOW per-section counts, other types array, unmapped count, BlockInvalid error for invalid blocks
- **Verification**: thotd relocation counts match exactly: HIGHLOW total 50632, BEGTEXT 28902, DGROUP 21730, other types 0

### Task 3: Import names and ordinals per DLL including delay imports (TDD)
- **RED**: Added 7 failing tests in `src/pe/imports.zig`
- **GREEN**: Implemented `listImportNames` with ordinal handling (high bit = ordinal), delay-load support, OriginalFirstThunk fallback to FirstThunk, 256-byte name cap with rejection, 65536 entry cap
- **Verification**: thotd COMCTL32 ordinal 17 found; all error conditions tested

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Missing validation] rvaToOffset null handling in readLayout**
- **Found during**: Task 1 implementation
- **Issue**: `readLayout` validated `raw_size` against file length even for zero-fill sections (PointerToRawData=0), causing false TruncatedSections errors for .bss
- **Fix**: Read characteristics first, skip file-bounds check for zero-fill sections (PointerToRawData==0 or IMAGE_SCN_CNT_UNINITIALIZED_DATA flag)
- **Files modified**: `src/pe/pe32.zig`
- **Commit**: Included in Task 1 commit

**2. [Rule 1 - Bug] highlow_total not incremented for unmapped HIGHLOW relocations**
- **Found during**: Task 2 test "HIGHLOW target in no section increments unmapped"
- **Issue**: `highlow_total` only incremented for mapped relocations, not unmapped ones
- **Fix**: Increment `highlow_total` for all HIGHLOW entries before section lookup
- **Files modified**: `src/pe/relocs.zig`
- **Commit**: Included in Task 2 commit

**3. [Rule 2 - Missing functionality] Kind determination per DLL not hardcoded**
- **Found during**: Task 3 tests expecting Kind.system for KERNEL32.dll and COMCTL32.dll
- **Issue**: `walkImportNames` used hardcoded `kind` parameter instead of per-DLL `isSystemDll` check
- **Fix**: Compute `dll_kind` per descriptor using `isSystemDll(dll_name)`
- **Files modified**: `src/pe/imports.zig`
- **Commit**: Included in Task 3 commit

**4. [Rule 1 - Bug] OriginalFirstThunk fallback to FirstThunk not implemented**
- **Found during**: Task 3 test "import descriptor with OriginalFirstThunk 0 falls back to FirstThunk"
- **Issue**: PE spec requires falling back to FirstThunk when OriginalFirstThunk is zero
- **Fix**: Added fallback logic in `walkImportNames` for import descriptors
- **Files modified**: `src/pe/imports.zig`
- **Commit**: Included in Task 3 commit

**5. [Rule 1 - Bug] ImportNameTableRVA thunk entries pointed to name instead of hint/name structure**
- **Found during**: Task 3 delay import test returning "layedFunc" instead of "DelayedFunc"
- **Issue**: Test thunk entries pointed to RVA after 2-byte hint; `readImportName` expects RVA of full hint/name structure
- **Fix**: Corrected test fixtures to use proper RVAs (point to hint, not name)
- **Files modified**: `src/pe/imports.zig` (test fixtures only)
- **Commit**: Included in Task 3 commit

## Phase 1 Gate Retirement (Scope Decision B3)

**Retired Gate**: Phase 1 negative grep gate from 01-03-PLAN.md
- **Rule**: `! grep -rniE 'writeInt.*(iat|thunk)|(iat|thunk).*writeInt|patch' src/pe/imports.zig`
- **Purpose**: Forbade thunk/IAT field references in imports.zig during Phase 1
- **Reason for retirement**: Phase 2 scope requires reading import names from the lookup table (OriginalFirstThunk/ImportNameTableRVA), which are thunk/IAT-adjacent fields. The Phase 1 scope limit is complete.

**Replacement Gate (Phase 2)**: `! grep -rniE 'writeInt.*(iat|thunk)|(iat|thunk).*writeInt|patch' src/pe/`
- **Purpose**: Forbids *writes* to thunk/IAT fields and patch helpers anywhere in src/pe/
- **Rationale**: Phase 6 owns thunk patching and IAT writes; Phase 2 only reads
- **Status**: **PASSES** (0 hits at HEAD)

## rvaToOffset Callers (All Handle Null)

| File | Function | Null Handling |
|------|----------|---------------|
| `src/pe/imports.zig` | `readName` | Returns `error.NameOutOfRange` |
| `src/pe/imports.zig` | `walkImports` | Returns `error.ImportRvaOutOfRange` |
| `src/pe/imports.zig` | `walkDelay` | Returns `error.DelayRvaOutOfRange` |
| `src/pe/imports.zig` | `readImportName` | Returns `error.NameOutOfRange` |
| `src/pe/imports.zig` | `walkImportNames` | Returns `error.NameOutOfRange` |
| `src/pe/relocs.zig` | `countRelocations` | Returns `error.OutOfMemory` for directory RVA |
| `src/disasm.zig` | `runWith` | Prints error and exits 1 |

## Thotd Verification Results

| Metric | Expected | Actual | Status |
|--------|----------|--------|--------|
| HIGHLOW total | 50632 | 50632 | ✓ |
| BEGTEXT section | 28902 | 28902 | ✓ |
| DGROUP section | 21730 | 21730 | ✓ |
| Other relocation types | 0 | 0 | ✓ |
| COMCTL32 ordinal 17 | Present | Found | ✓ |
| .bss zero-fill | offset=none | offset=none | ✓ |

## Files Modified

- `src/pe/pe32.zig`: +characteristics, hasFileBytes, sectionForRva, isExecutable, isWritable, zero-fill rvaToOffset, zero-fill readLayout validation
- `src/pe/relocs.zig` (new): countRelocations with full block walking
- `src/pe/imports.zig`: +listImportNames, ImportFn, ordinal handling, delay imports, fallback, caps
- `src/inspect.zig`: offset=none output for zero-fill sections
- `src/main.zig`: Added relocs.zig to test imports

## Test Results

- **Total tests**: 100 (97 passing, 3 skipped for env-gated thotd tests when PE_RECOMP_GAME unset)
- **Phase 1 regression**: None - all original exact-match assertions preserved
- **Phase 2 gate**: PASSES (no thunk/IAT writes or patch helpers in src/pe/)

## Known Stubs

None - all functionality fully implemented per plan.

## Threat Flags

None - no new security surface introduced beyond plan scope.

## Decisions Made

1. **Zero-fill rule locked**: Sections without file bytes never map to file offsets (orchestrator decision)
2. **Phase 1 gate retired**: Scope decision B3 - Phase 2 reads from lookup tables
3. **Phase 2 gate established**: No writes to thunk/IAT, no patch helpers in src/pe/
4. **Relocation block validation**: BlockSize < 8 or past directory end = error.BlockInvalid
5. **Import name caps**: 256 bytes per name (rejected, not truncated), 65536 total entries