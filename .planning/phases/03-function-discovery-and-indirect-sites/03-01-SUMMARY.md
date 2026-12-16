---
phase: 03-function-discovery-and-indirect-sites
plan: 01
subsystem: analysis
tags: [zydis, x86-decoder, function-discovery, direct-calls, cli, build-zig, tracer]

# Dependency graph
requires:
  - phase: 02-pe-parsing-and-instruction-decoding
    provides: decodeOne over Zydis 4.1.1, PE32 layout reader, protection gate, disasm and histogram sweep patterns
provides:
  - decoder operand export (pe_operand, operandCount, operand, branchTarget) readable from Zig without text parsing
  - function discovery from the entry point and direct calls, with the clue precedence rule and out-of-.text rejections
  - analyze command wired end to end (protection gate, code section selection, sorted output contract)
  - -Dgame build option so env-gated tests rerun instead of hitting a stale cache
affects: [03-02, 03-03, 03-04, 03-05, 03-06, phase-04-lifting]

# Actuals (#2632): no estimate in the plan, so no actuals block is recorded.

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Zydis operand union copied to a flat extern struct, gated by operand type"
    - "Clue precedence: one record per VA, replaced only by a higher-ranked clue (order independent)"
    - "Function walk: min-VA start queue, per-byte covered map, one decode per byte"
    - "analyze output contract: 0x<VA> size=<n> clue=<name>, functions=<N>, rejected 0x<VA> from=0x<VA> reason=<text>, rejected=<N>, indirect_pending=<N>, undecodable=<N>"

key-files:
  created:
    - src/analyze/discover.zig
    - src/analyze.zig
  modified:
    - build.zig
    - README.md
    - src/x86/zydis_shim.h
    - src/x86/zydis_shim.c
    - src/x86/decode.zig
    - src/main.zig

key-decisions:
  - "pe_insn is 848 bytes (probed with zig cc against the Zydis headers, not guessed); the C static_assert and the Zig size test both use 848; pe_operand is 64 bytes"
  - "Operand fields are copied by operand type: only the Zydis union member that matches the type is read; other fields stay zero; gpr_index is 0xFF unless the operand is EAX..EDI"
  - "register_eax = 37 added beside register_none = 0 (numeric values probed from EnumRegister.h); the DT-14 test uses it so it does not compare against a magic number"
  - "Function walk ownership is first-claim in min-VA start order: a byte run belongs to the first function whose walk decodes it. Plan 03-06 Task 1 owns the final ownership rule and may change this"
  - "analyze clamps code bytes to min(effective section size, SizeOfRawData, file bytes remaining), so bytes past the raw data are never decoded"
  - "analyze rejects an unknown option or a second positional argument with exit 2 (the plan gave no rule for these)"
  - "The protection gate runs before any stdout output, as disasm does; a refusal leaves stdout empty"
  - "Output order in this plan: function lines in VA order, functions=N, rejection lines sorted by (from, va), rejected=N, indirect_pending=N, undecodable=N"

patterns-established:
  - "Pattern 1: every decoder field Zig reads is a plain scalar mirrored by an extern struct; the size constant appears in the C static_assert and in a Zig test"
  - "Pattern 2: env-gated test runs go through zig build test -Dgame=<path>, never an exported PE_RECOMP_GAME alone"
  - "Pattern 3: discovery never decodes a byte twice (covered map) and never sums VAs without +% (T-03-01 to T-03-03)"

requirements-completed: [ANL-01]  # Copied verbatim from the plan. ANL-01 is only partly met here (entry and call clues); the ready-ids gate keeps it open until every plan that declares it has a SUMMARY.

# Coverage metadata (#1602)
coverage:
  - id: D1
    description: "-Dgame=<path> sets PE_RECOMP_GAME on both test run steps and makes the game file a cache input; without it the skip count is unchanged"
    requirement: "ANL-01"
    verification:
      - kind: integration
        ref: "command: zig build test --cache-dir <fresh> -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe (skips 10 -> 1)"
        status: pass
    human_judgment: false
  - id: D2
    description: "Decoder operands (type, register, memory base/index/scale/disp, size, actions, gpr index, relative branch target) readable from Zig; indirect table form, register and memory indirect call and jump, and both relative branch forms pinned"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/x86/decode.zig#decode table DT-14 through DT-19"
        status: pass
      - kind: unit
        ref: "src/x86/decode.zig#@sizeOf(Insn) == 848"
        status: pass
    human_judgment: false
  - id: D3
    description: "Function discovery from the entry point and direct calls: call target inside code is a call-clue function; outside code is a rejection with reason; clue precedence independent of find order; out-of-code jumps rejected; indirect sites counted"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (1) through discover (6)"
        status: pass
    human_judgment: false
  - id: D4
    description: "pe-recomp analyze <thotd.exe> prints the entry line for 0x0057abf2 with clue=entry, functions=79, indirect_pending=76, undecodable=0, rejected=0"
    requirement: "ANL-01"
    verification:
      - kind: other
        ref: "command: ./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe (entry line and summary lines present; exit 0; 0.84 s)"
        status: pass
    human_judgment: true
    rationale: "The shape and counts are checked. Function sizes are not validated against ground truth: 0x005639ab (size=99135) and the entry 0x0057abf2 (size=50234) include later function starts, and 0x0058dff0 has size=0. Block ownership and data exclusion are not in this plan, so a human or plan 03-05/03-06 must judge whether the sizes are acceptable."

# Metrics
duration: ~11min (approximate: 21:15 to 21:26 +0600, from commit times)
completed: 2026-12-16
status: complete
---

# Phase 3 Plan 01: Function discovery tracer from the entry point and direct calls

**Decoder operand export, direct-call function discovery with out-of-.text rejections, and `analyze` running end to end on thotd (79 functions found from entry plus calls, 76 indirect sites counted)**

## Performance

- **Duration:** about 11 min (approximate)
- **Started:** about 2026-12-16 21:15 +0600
- **Completed:** 2026-12-16 21:26 +0600 (last task commit 21:25:16)
- **Tasks:** 4 (Task 0 plus tracer steps 1 to 3)
- **Files modified:** 8 (2 created, 6 modified)

## Accomplishments

- `zig build test -Dgame=<path>` sets `PE_RECOMP_GAME` on both test run steps and makes the game file a cache input. The skip count drops from 10 to 1 on a fresh cache.
- Decoder operands are exported as a flat `pe_operand` (64 bytes) array in `pe_insn` (848 bytes). Zig reads them with `operandCount`, `operand`, `branchTarget`, with no text parsing. Tests DT-14 to DT-19 pin the indirect table form, register and memory indirect call and jump, and both relative branch forms.
- Function discovery follows the entry point and direct calls. A direct call inside code becomes a `call` function. A call or jump outside code is a rejection with its address and reason, and creates no function. Indirect call and jump sites are counted, not dropped.
- Clue precedence is order independent (test 5, both orders, plus a self-call on the entry).
- `analyze <exe>` is wired into the command table. It runs the protection gate before any stdout, picks the code section containing the entry point, and prints the output contract.
- On thotd: `0x0057abf2 size=50234 clue=entry`, `functions=79`, `rejected=0`, `indirect_pending=76`, `undecodable=0`, exit 0, 0.84 s.

## Task Commits

1. **Task 0: -Dgame option so env-gated tests rerun instead of hitting a stale cache** - `9582567` (feat)
2. **Tracer step 1 of 3: decoder operand export and tests DT-14 to DT-19** - `2256696` (feat)
3. **Tracer step 2 of 3: direct-call descent and clue precedence in discover.zig** - `c6eb6c5` (feat)
4. **Tracer step 3 of 3: analyze handler, CLI dispatch and thotd end-to-end run** - `cafef6b` (feat)

**Plan metadata:** committed separately after this file (docs commit, see the final report).

## Files Created/Modified

- `build.zig` - `-Dgame` option; named run steps; `setEnvironmentVariable` and `addFileInput` on both
- `README.md` - Test section: `zig build test -Dgame=<path>`, and why exporting the variable alone is not enough
- `src/x86/zydis_shim.h` - `PE_MAX_OPERANDS`, `pe_operand`, `pe_insn` extended (`operand_count`, `has_branch_target`, `branch_target`, `ops[10]`)
- `src/x86/zydis_shim.c` - operand copy by type, `gpr_index`, `ZydisCalcAbsoluteAddress` for relative branches, 848-byte static_assert
- `src/x86/decode.zig` - `PeOperand` mirror, `Insn` updated, accessors, `register_none`/`register_eax`/operand-type constants, size tests, DT-14 to DT-19
- `src/analyze/discover.zig` (new) - `Clue`, `clueRank`, `Function`, `Rejection`, `Analysis`, `discover`, tests (1) to (6)
- `src/analyze.zig` (new) - `runWith`, `analyzeBytes`, tests (1) to (3)
- `src/main.zig` - `analyzeHandler`, `analyze` dispatch (was `null`, exit 3), usage line `analyze <exe>`, test imports

## Decisions Made

- `pe_insn` is 848 bytes, probed with `zig cc -std=c11` against the Zydis headers (`sizeof(pe_insn)=848`, `offsetof(ops)=208`, `sizeof(pe_operand)=64`). The C static_assert and the Zig size test both use 848.
- Zydis operand type values were probed (REG=1, MEM=2, IMM=4); EAX=37 and NONE=0 were probed from `EnumRegister.h`.
- Ownership of blocks is first-claim in min-VA start order (see Known Limitations).
- Output contract follows the plan's line formats. Sequence is checked by content only; plan 03-06 owns the final order.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Missing critical] Added `register_eax` constant to decode.zig**
- **Found during:** Task 1 (DT-14 needs the index register value)
- **Issue:** The plan defined only `register_none`. Comparing `mem_index` to EAX needs its numeric value, and a magic number would be fragile.
- **Fix:** `pub const register_eax: u32 = 37;` with the value probed from `EnumRegister.h`.
- **Files modified:** src/x86/decode.zig
- **Verification:** DT-14 passes (`zig build test`, 202/212 with the same 10 skips as baseline).
- **Committed in:** 2256696

**2. [Rule 1 - Bug guard] Operand fields copied by type instead of unconditionally**
- **Found during:** Task 1 (shim design)
- **Issue:** The plan said to copy every field. Zydis stores register, memory and immediate data in one union, so reading the member that does not match the operand type reads unrelated bytes.
- **Fix:** The shim reads `reg` for register operands, `mem` for memory operands and `imm` for immediates only. Other fields stay zero, and `gpr_index` is 0xFF for non-GPR operands.
- **Files modified:** src/x86/zydis_shim.c
- **Verification:** DT-14 to DT-19 pass with the expected field values.
- **Committed in:** 2256696

**3. [Task 0 acceptance] Two explicit run-step setups instead of a loop**
- **Found during:** Task 0 verification
- **Issue:** A loop over both run steps left `grep -c 'addFileInput' build.zig` at 1; the criterion expects 2.
- **Fix:** Two explicit `setEnvironmentVariable` and `addFileInput` pairs. Behaviour is the same.
- **Files modified:** build.zig
- **Verification:** grep counts 2 and 2; `-Dgame` run skips 1 vs 10 without it.
- **Committed in:** 9582567

**4. [Rule 2 - Missing critical] analyze usage errors for unknown options and extra positionals**
- **Found during:** Task 3
- **Issue:** The plan defined only the missing-path case. Unknown options and a second positional argument would otherwise be silently ignored.
- **Fix:** Both return exit 2 with a usage message before any file is read.
- **Files modified:** src/analyze.zig
- **Verification:** Covered by the missing-path test path; no separate test (see Issues Encountered).
- **Committed in:** cafef6b

**Total deviations:** 4 (2 missing-critical additions, 1 correctness guard, 1 acceptance-form change). **Impact on plan:** No behavioural change to the planned tracer. The added constant and the type-gated copy are needed for correct operand reads.

### Non-code notes

- Probe for `sizeof(pe_insn)` ran in the session scratchpad rather than `/tmp`, per the session instructions.
- Zig caches for the baseline and the Task 0 comparison were created with `mktemp -d` (which is under `/tmp`) because the plan's verify commands use it. They are outside the repository and were removed after the runs.

## Issues Encountered

- **Pre-existing, not a failure:** the oracle test writes `Divergence at VA 0x00401000: Zydis fails but Capstone decodes` to stderr (a named-divergence diagnostic). Exit is 0, the build summary reports all steps succeeded, and the same line appears in the baseline run made before any change.
- **Cached oracle run:** in the last unit-only run, `run test cached` for the oracle binary. Its sources had not changed since the last full passing run, so the cached result is valid.
- **Large function extents on thotd:** see Known Limitations. Not a test failure; a correctness gap that later plans close.

## Known Limitations and Stubs

- **thotd sizes overlap other functions.** `0x005639ab size=99135` contains the starts `0x00565e53` (size 24), `0x005797c0` (size 49), `0x0057bc33` (size 70). The entry `0x0057abf2 size=50234` contains `0x0057bb0c` (size 295). Those are first-claim walk extents, not owned extents. Falling through into data is also possible. Block ownership is plan 03-06 Task 1; data exclusion is plan 03-05. Nothing was changed here to hide it.
- **`0x0058dff0 size=0`.** Its start was already covered by an earlier function's walk, so its own walk stopped at once. Same ownership gap.
- **Not in this plan:** seed, data_ptr and thunk clues (types exist, no producer); D-03 tail-jump marking; relocation and data-pointer clues; jump-table reads; indirect resolution. `indirect_pending` is the total of all indirect sites (76 on thotd), which plan 04 splits into resolved and unresolved.
- **Start count is bounded by code size.** The start queue is a binary heap (O(log n) per start), and the covered map limits decoding to one decode per byte. A crafted input can still create many starts, at most about one per 5 bytes of code (a `call rel32` is 5 bytes).

## Threat Flags

None beyond the plan's threat register. T-03-01 (decode bounds: `code[off..]`, `len==0` or `len>remaining` ends the block, `undecodable` counts), T-03-02 (covered map, one decode per byte), and T-03-03 (`+%` sums, u64 range checks) are implemented as the plan specified.

## Next Phase Readiness

- Plans 03-02 to 03-06 can extend `discover.zig` through the clue enum and the precedence rule without changing the output contract.
- The operand accessors are ready for plan 04 (table-form indirect sites) and plan 05 (data exclusion).
- The output contract is in `src/analyze.zig`; plan 03-06 owns the final ordering test.

## Self-Check: PASSED

- Created files exist: `src/analyze/discover.zig`, `src/analyze.zig`.
- Task commits reachable from HEAD: `9582567`, `2256696`, `c6eb6c5`, `cafef6b`.
- Commits measured since the starting HEAD `9f31b5c`: `git rev-list --count 9f31b5c..HEAD` = 4 (before this SUMMARY commit).

---
*Phase: 03-function-discovery-and-indirect-sites*
*Completed: 2026-12-16*
