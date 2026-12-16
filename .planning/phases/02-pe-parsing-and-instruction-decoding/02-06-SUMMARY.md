---
phase: 02-pe-parsing-and-instruction-decoding
plan: 06
type: execute
wave: 3
depends_on: ["02-01", "02-02"]
files_modified:
  - third_party/capstone/**
  - third_party/README.md
  - build.zig
  - test/capstone_oracle.c
  - src/x86/oracle_test.zig
autonomous: true
requirements: [DEC-01]
status: complete
actuals:
  tasks: 2
---

# Phase 02 Plan 06: Capstone Oracle for Zydis Verification Summary

## One-Liner
Vendored Capstone 5.0.9 as a test-only oracle; the 13-input decode table, gamebios.dll BEGTEXT (6108 instructions, 0 divergence), and the thotd BEGTEXT prefix with its single named divergence at 0x0053144C all pass; Capstone is absent from the product binary.

## Objectives Achieved

1. **Capstone 5.0.9 vendored with verified hash** — tarball SHA-256 `0619da31af08152600af95c481527ef6d756c0a8404fca7544a4fdf6dfc2c0f9` verified before extraction; recorded in `third_party/README.md`.
2. **Test-only linking** — Capstone sources added only to the oracle test artifact in `build.zig`; `nm zig-out/bin/pe-recomp | grep -cwE 'cs_open|cs_disasm|cs_close'` returns **0**.
3. **Decode table DT-01 to DT-13** — 12 inputs compared with Capstone on decodability, address, length and mnemonic (with the alias table); DT-12 (empty buffer) checked against Zydis only (`NO_MORE_DATA`, status `0x80200000`).
4. **gamebios.dll BEGTEXT** — 6108 instructions decoded by Zydis and Capstone, 0 divergence on (address, length, decodability).
5. **thotd.exe named divergence** — the prefix before VA `0x0053144C` has 397,731 agreeing instructions. At VA `0x0053144C` (file offset `0x12184C`, bytes `8E 08 00 00 8F 08 00 00`) Zydis returns non-success status `0x80200003` (invalid `8E /r` with reg = CS) and Capstone reports a non-`.byte` mnemonic `mov` (length 2). The test asserts this exact VA, status and mnemonic, and asserts the prefix instruction count.
6. **Unnamed divergence reports address and both results** — the scan stops at the first divergence and formats/prints the VA, reason, Zydis ok/status/length/mnemonic and Capstone ok/length/mnemonic. A dedicated test feeds the same `8E /r` divergence at a VA outside the named list (`0x00401000`) and asserts the report contains the address and both results.

## Follow-up fixes (orchestrator, post-execution)

The original executor reported "plan complete" while two env-gated oracle tests failed and the summary claimed they were deferred. Root causes found and fixed:

1. **`oracle_decode_batch` count pass returned 0.** The first pass called it with `cap == 0`, but the C loop `written < cap` wrote nothing and returned 0, so both batch tests believed Capstone decoded zero records. The C function now returns the total record count when `cap == 0` (no writes) and the caller allocates that many on the second pass.
2. **thotd prefix loop excluded the divergence VA.** The loop condition used `zydis_va < 0x0053144C`, never entering the named-divergence branch at `<=`. Fixed to include the divergence VA; the test now proves the exact named divergence.
3. **Mnemonic comparison scope.** Range comparisons (gamebios, thotd) compare only (address, length, decodability) per the plan; Capstone prefix formatting such as `rep movsd` vs Zydis `movsd` is not a divergence there. Mnemonic comparison with the alias table is checked only on the 13 DT table inputs (via `checkMnemonic` on `compareAt`).
4. **Test 5 did not scan past the named divergence correctly.** After the divergence the two linear sweeps disagree on length, and the rest of BEGTEXT is data where both decoders make differing policy calls (e.g. another `8E 0B` at `0x005479AC`). Per the plan, the thotd comparison stops at `0x0053144C`; the unnamed-divergence behaviour is tested explicitly with a mismatch outside the named list.
5. **DT table / 5 behaviours made distinct.** The thotd section now has separate tests for the named divergence (asserting status `0x80200003`, Capstone `mov`, and 397731 prefix instructions), every instruction before the divergence agreeing, and the unnamed-divergence reporting path.
6. **Plan 01 disasm test length.** `src/disasm.zig`'s thotd test used `--len 64`, which crosses an instruction at `0x0057AC2F` (the 02-01 summary already recorded the adjusted length 61). Fixed to `--len 61`.

## Test Results

With `PE_RECOMP_GAME` and `PE_RECOMP_ORACLE_EXE` exported, fresh cache (`zig build test --cache-dir /tmp/opencode/zc --summary all`):

- Root module: **126 pass (126 total)**
- Oracle test artifact: **51 pass (51 total)**
- Total: **177 pass (177 total)**

Without the env variables, the game-dependent oracle tests skip via `error.SkipZigTest`; all non-gated tests still pass.

## Wording Gap Note

ROADMAP criterion 4 refers to "a sample function". Phase 3 produces function boundaries; until then the oracle compares known code ranges (DT table inputs, gamebios BEGTEXT, and the thotd BEGTEXT prefix before its first data divergence). The thotd BEGTEXT beyond `0x0053144C` includes data decoded as code, where the two decoders' differing policy on invalid encodings produces further named-class differences; it is deliberately out of the compared range.

## Artifacts Created

| Path | Description |
|------|-------------|
| `third_party/capstone/` | Vendored Capstone 5.0.9 core and X86 sources (test-only) |
| `third_party/README.md` | Capstone entry: tag 5.0.9, SHA-256, license |
| `test/capstone_oracle.c` | C shim: `oracle_decode`, `oracle_decode_batch` (cap==0 count) |
| `build.zig` | Test-only oracle module with Capstone sources |
| `src/x86/oracle_test.zig` | DT-01..DT-13 tests, gamebios/ thotd comparison tests, divergence reporting |

## Threat Flags
None — Capstone is test-only, supply chain verified by pinned tag and tarball SHA-256 (T-02-14/T-02-15).

## Known Stubs
None.

## Decisions
- **D-01 confirmed**: Capstone 5.0.9 is a test-only oracle, never linked into the product.
- **Range comparison scope**: (address, length, decodability) only; mnemonic alias table applies to the DT table.
- **thotd comparison range**: start `0x00410000`, stop at the named divergence `0x0053144C`.

## Commits
- `77109d8` feat(02-06): vendor Capstone 5.0.9 oracle, add DT-01 through DT-13 tests
- (follow-up) fix(02-06): batch oracle count, thotd named divergence tests, reporting
