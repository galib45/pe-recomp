---
phase: 03-function-discovery-and-indirect-sites
plan: 03
subsystem: analysis
tags: [jump-tables, relocations, data-exclusion, excluded-bytes, fixpoint, function-discovery, x86-decoder]

# Dependency graph
requires:
  - phase: 03-function-discovery-and-indirect-sites
    provides: discover.zig clue precedence, relocation sites (highlowSites), data_ptr clue, config skip ranges (plans 03-01, 03-02)
provides:
  - relocation-run jump tables with entry counts (tables.zig findRuns, readTable)
  - code-section relocated pointers classified as data_ptr starts or D-02 rejections (codeSitePointers)
  - excluded-byte map rebuilt per pass, decode guard with ambiguous records (D-07)
  - data constants (D-08 rule c) and a bounded fixpoint (at most 8 passes)
affects: [03-04, 03-05, 03-06, phase-04-lifting]

# Actuals (#2632): no estimate in the plan, so no actuals block is recorded.

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Static inputs (starts, tables, data-word candidates) computed once; each fixpoint pass rebuilds only the excluded map and the walk"
    - "Convergence: same function starts and same excluded map as the previous pass, and an empty block queue"
    - "Ambiguous decode: a block start or an instruction that touches an excluded byte is printed and counted, never decoded"

key-files:
  created:
    - src/analyze/tables.zig
  modified:
    - src/analyze/discover.zig
    - src/analyze.zig
    - src/main.zig
    - .planning/phases/03-function-discovery-and-indirect-sites/03-03-SUMMARY.md

key-decisions:
  - "D-06 cap: RESOLVED (user default): no cap, as written; recorded 2026-12-16. readTable reads until the first non-code word or the end of its section."
  - "min_run_sites = 4 (discretion default from RESEARCH). thotd gives 162 runs, which matches the research count."
  - "Tables take the section slice and image_base, not the whole pe32.Layout. discover.Inputs already carries those fields. Run starts are RVAs and table records are VAs."
  - "Ambiguous records are one per address. A block start reached from two branches prints once; excluded_overlap is the number of distinct addresses."
  - "Block seeds and the carried queue are walked in every pass, so a seed stays in the final output. Plan 04 queues table entries through the same queue."
  - "Code-section relocated words that store a non-code value are D-02 rejections (listed, not dropped), per the D-02 volume decision in 03-02. This adds 24,936 rejection lines on thotd."
  - "exclusion_passes and unresolved_queued are printed only when the bound stops the fixpoint, as the plan specifies. thotd converges, so neither line appears."

patterns-established:
  - "Pattern 1: a relocation run is four or more consecutive 4-byte-apart HIGHLOW sites in the code whose stored values are code addresses; the table is read from the run start, not from the run"
  - "Pattern 2: the excluded map is built from scratch each pass from table ranges, skip ranges and data constants that no decoded instruction has reached"

requirements-completed: [ANL-01, ANL-02]  # Copied verbatim from the plan frontmatter. Neither is marked complete here: the ready-ids gate and the requirements writer were not run (see Deviations and Issues).

# Coverage metadata (#1602)
coverage:
  - id: D1
    description: "Relocation runs of four or more code-address words in .text are reported as tables with address and entry count (table at 0x... entries=N); thotd gives tables=162"
    requirement: "ANL-02"
    verification:
      - kind: unit
        ref: "src/analyze/tables.zig#findRuns (1) (2); src/analyze/tables.zig#readTable (3) (4) (5) (6)"
        status: pass
      - kind: other
        ref: "command: ./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe (tables=162)"
        status: pass
    human_judgment: true
    rationale: "The count matches the research estimate, but whether each listed table is a real jump table is not judged here. Plan 04 resolves indirect sites against these tables."
  - id: D2
    description: "A table's bytes are not decoded: a block start on an excluded byte or an instruction covering one is printed as ambiguous and not kept (excluded_overlap=172 on thotd)"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (C1) (C3) (C6) (D2)"
        status: pass
      - kind: other
        ref: "command: ./zig-out/bin/pe-recomp analyze <thotd> (excluded_overlap=172, 172 ambiguous lines)"
        status: pass
    human_judgment: true
    rationale: "The guard is proven on synthetic code. On thotd, 172 ambiguous addresses are reported but not judged against the real data layout."
  - id: D3
    description: "A relocated code-section word that stores a code address and is not a table entry is a data_ptr start (clue data_ptr with from = the word's address)"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (C5)"
        status: pass
    human_judgment: false
  - id: D4
    description: "A data constant named by a non-branch absolute operand is excluded when no code reaches it, and a constant that code reaches stays code"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (D2) (D4)"
        status: pass
    human_judgment: false
  - id: D5
    description: "The exclusion fixpoint is bounded at 8 passes, converges when starts and the map are unchanged and the queue is empty, and queued block starts are decoded before convergence"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (D7)"
        status: pass
      - kind: other
        ref: "command: thotd analyze (converges after 2 passes; measured with temporary prints, removed before commit)"
        status: pass
    human_judgment: false
    rationale: "The 8-pass bound path (converged=false, unresolved_queued) is implemented but not exercised by any test or by thotd."
  - id: D6
    description: "The thotd analyze run completes with exit 0, tables and excluded_overlap lines present, and the test suite passes with -Dgame"
    requirement: "ANL-02"
    verification:
      - kind: integration
        ref: "command: zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe --cache-dir <fresh> (248/249 passed, 1 skipped; exit 0)"
        status: pass
    human_judgment: true
    rationale: "undecodable rose from 74 to 98 and four of the five non-data call/jump rejections still point at misdecoded data. Both are reported as open concerns below, not resolved by this plan."

# Metrics
duration: unknown (not timed)
completed: 2026-12-16
status: complete
commits: 2
plan_head_before: 5555ed4
plan_head_after: b5562b3
---

# Phase 3 Plan 03: Jump tables, excluded bytes and data constants keep data out of the decoder

**Relocation-run jump tables reported with entry counts (162 on thotd), code-section relocated pointers classified, and an excluded-byte map with ambiguous-decode reporting and a bounded fixpoint; thotd converges in 2 passes with 3261 functions, 172 ambiguous decodes and 98 undecodable, two of which are open concerns.**

## Performance

- **Duration:** not timed
- **Tasks:** 4 of 4 (Task 1, Task 2 with 2b, Task 3)
- **Commits:** 2 code commits plus this SUMMARY commit
- **Files modified:** 4 source files, 1 created, plus this SUMMARY

## Accomplishments

- `tables.zig` finds relocation runs (four or more consecutive 4-byte-apart HIGHLOW sites in the code section whose stored values are code addresses). On thotd: 162 runs, the research count.
- `readTable` reads each table from its start until the first non-code word or the end of its section. No cap (D-06, resolved as no cap). A zero-entry result is valid.
- `codeSitePointers` classifies relocated words in executable sections that are not table entries. A code address is a `data_ptr` start; a value inside the image but outside `.text` is `data pointer outside .text`; a value in no section is `data pointer outside any section`. Unreadable sites are counted in `reloc_skipped`.
- The excluded-byte map is rebuilt each pass from table ranges (rule a), config skip ranges (rule b), and data constants that no decoded instruction has reached (rule c). A block that starts on an excluded byte, or an instruction that covers one, is printed as `ambiguous 0x... reason=decode overlaps excluded bytes` and is not decoded.
- Passes run at most 8 times. The fixpoint converges when the function starts and the excluded map are unchanged and the block queue is empty. On thotd it converges after 2 passes.
- `analyze` prints one `table at 0x... entries=N` line per table, then `tables=N`, then the ambiguous lines and `excluded_overlap=N`. It prints `exclusion_passes=8 converged=false` and `unresolved_queued=N` only when the bound stops the fixpoint.

## Task Commits

1. **Task 1: table runs, bounded table reads and code-section pointer candidates** - `414a515` (feat)
2. **Task 2 and Task 2b: excluded-byte map, decode guard, data constants, bounded passes and output** - `b5562b3` (feat). Tasks 2 and 2b change the same `discover.zig` and the output in `analyze.zig`, so they are one commit (see Deviations).
3. **Task 3: D-06 cap resolution** - no code change; recorded in this SUMMARY (`D-06 cap: RESOLVED (user default): no cap, as written; recorded 2026-12-16`).

**Plan metadata:** this SUMMARY commit (docs). See Issues Encountered for what was not updated.

## Files Created/Modified

- `src/analyze/tables.zig` (new) - `min_run_sites`, `Run`, `findRuns`, `TableRead`, `readTable`, `PtrKind`, `PtrCandidate`, `PtrPass`, `codeSitePointers`; 7 tests
- `src/analyze/discover.zig` - `Table`, `Analysis` fields (`tables`, `ambiguous`, `decoded`, `excluded_count`, `passes`, `converged`, `unresolved_queued`); `Walker` with excluded map, decode guard and data constants; `Static` inputs; `Pass`; `runPass`; `discoverSeeded` (bounded fixpoint); 7 new tests (C1, C3, C5, C6, D2, D4, D7); test (5) takes the new `Walker.init` arguments
- `src/analyze.zig` - table, ambiguous, `excluded_overlap`, and bound lines
- `src/main.zig` - test block imports `analyze/tables.zig`

## Decisions Made

- **D-06 cap: RESOLVED (user default): no cap, as written.** Recorded 2026-12-16. No cap constant exists.
- `min_run_sites = 4` (discretion default). It gives 162 runs on thotd.
- `tables.zig` takes the section slice and `image_base`, not `pe32.Layout`. `discover.Inputs` already has both.
- Ambiguous records are one per address.
- Block seeds are walked in every pass, so they remain in the final output.
- Code-section relocated words with non-code values are D-02 rejections, per the 03-02 volume decision.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] `var last` never mutated**
- **Found during:** first `zig build test` after writing `discover.zig`
- **Issue:** Zig rejected a `var` that is never reassigned.
- **Fix:** Changed to `const`.
- **Files modified:** src/analyze/discover.zig
- **Commit:** b5562b3 (part of the task commit)

**2. [Plan adjustment] Tasks 2 and 2b in one commit**
- **Issue:** both change `discover.zig` and the output in `analyze.zig`. Splitting them would leave the output and the discovery state out of step.
- **Fix:** one commit, `b5562b3`. Task 1 is its own commit, `414a515`, and builds on its own.

**3. [Signature] Table helpers take `sections` and `image_base`**
- **Issue:** the plan named `layout` (a `pe32.Layout`) as the parameter. `discover.Inputs` carries `sections` and `image_base` and not the whole layout.
- **Fix:** the helpers take those two values. Behaviour is the same.

**4. [Rule 2 - Missing critical] Ambiguous records keyed by address**
- **Issue:** a block start reached from two branches would print twice, and the count would not match the number of distinct excluded-byte decodes.
- **Fix:** one record per address. `excluded_overlap` equals the number of printed ambiguous lines.

**5. [Scope - plan 04] Two items left for plan 04**
- The indirect-site table ranges (rule a2) need resolved indirect sites, which exist only after plan 04.
- The thunk scan (plan 04 task 2) is not implemented.
- The queue mechanism exists (carried across passes, drained before convergence). Nothing adds to it in this plan. Plan 04 queues table entries through it.

**6. [Output] Pass count is printed only at the bound**
- **Issue:** the plan prints `exclusion_passes` only when the bound stops the fixpoint, so the normal thotd output does not show how many passes ran.
- **Fix:** kept to the plan. The thotd count (2) was measured with temporary debug prints in `discover.zig` and `analyze.zig`, which were removed. The final `discover.zig` was byte-compared against the tested copy before the commit. The removed prints are not in the commit.

**Total deviations:** 6 (1 blocking compile fix, 1 commit grouping, 1 signature, 1 missing-critical key choice, 1 plan 04 scope boundary, 1 output choice). **Impact:** no change to the planned behaviour. The thotd output is identical to the measured run.

## Issues Encountered

- **thotd `undecodable` rose from 74 to 98 (open).** The final pass has 98 undecodable events; across the two passes they come from 96 distinct addresses. Two groups: addresses at an 8-byte stride in `BEGTEXT` (`0x004bebc0` to `0x004beda0`), and the small-integer table at `0x0051e810` in `BEGTEXT`. Both are data inside `.text` that `data_ptr` starts reach. The `0x0051e810` table is pointed to by a pointer table in `DGROUP` (non-executable; file offset `0x1dcfa4`). These are not 4-byte relocation runs, so the table rules in this plan do not cover them. The 8-byte-stride group was not identified further. Plan 03-05 (data exclusion) and plan 04 (table form in data sections) should take them.
- **Four call/jump rejections remain (open), plus one new one.** `0x0051ed69`, `0x0051edfc`, `0x0051f201` and `0x005935c3` are decoded from the same misdecoded data as above. The new one is `0x0000f52f` from `0x0048f4b4`, near the stride-8 region. Not diagnosed further.
- **Rejection volume.** `rejected=45000`: 20,059 from data words (unchanged from 03-02), 24,936 new from code-section sites storing non-code values, plus 5 call/jump rejections. The 24,936 are the D-02 "list every" rule applied to code-section sites. A per-section summary is a 03-06 or later decision.
- **Function count rose from 1901 to 3261.** Calls went from 955 to 1352 and `data_ptr` from 945 to 1908. The new starts come from code-section pointers. Function sizes are not validated; plan 03-06 owns ownership and extents.
- **First test run reported `cached`.** After a doc-comment edit, the run was repeated with a fresh cache directory (`--cache-dir`). That run passed (see Verification).
- **Not updated:** `.planning/STATE.md` (a pre-existing uncommitted change, which this plan did not touch and did not commit), `.planning/ROADMAP.md`, and the requirements writer. ANL-01 and ANL-02 are not marked complete. The ready-ids gate was not run. The orchestrator should do these.

## Known Stubs

None in code. The thunk clue still has no producer, as before this plan. The indirect-site table ranges (rule a2) and the thunk scan are deferred to plan 04, as listed under Deviations.

## Threat Flags

None beyond the plan's threat register. T-03-06 (table reads): `readTable` bounds each read by its section and the file. T-03-07 (exclusion fixpoint): at most 8 passes, with the bound and `converged=false` printed; the bound path is not exercised by a test (see Known gaps). T-03-SC: no package install.

## Verification

Commands run on this tree (HEAD `b5562b3`):

- `zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe --cache-dir <fresh> --summary all`: `Build Summary: 5/5 steps succeeded; 248/249 tests passed (1 skipped)`; exit 0. The root suite is 191/191: plan 02's 177 plus 7 `tables.zig` tests and 7 new `discover.zig` tests. The one skip is the oracle skip that plan 01 measured.
- `./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe`: exit 0, 2.4 s.
  - `functions=3261`, `tables=162`, `rejected=45000`, `excluded_overlap=172`, `indirect_pending=1229`, `undecodable=98`, `reloc_skipped=0`
  - Clues: `entry` 1, `call` 1352, `data_ptr` 1908
  - No `exclusion_passes` or `unresolved_queued` line (converged)
- Acceptance greps: `grep -c min_run_sites src/analyze/tables.zig` = 3; `grep -c '@import("analyze/tables.zig")' src/main.zig` = 1; `grep -c ambiguous src/analyze/discover.zig` = 22; `grep -c reloc_skipped src/analyze/discover.zig` = 8; `excluded_overlap` appears 1 time in `analyze.zig` and 1 time in `discover.zig` (2 total); `exclusion_passes` 2 in `analyze.zig`; `unresolved_queued` 1; `ambiguous 0x` 1; no `max_table` in `tables.zig`.
- Baseline before this plan (same command): `functions=1901`, `rejected=20063`, `indirect_pending=783`, `undecodable=74`, `reloc_skipped=0`.
- Pass count on thotd: pass 1 `same=false`, pass 2 `same=true`, queue empty. Measured with temporary prints, removed before commit.

Bound path (8 passes, `converged=false`, `unresolved_queued`): implemented, not exercised.

## Self-Check: PASSED

- Created files exist: `src/analyze/tables.zig`, this SUMMARY.
- Modified files exist: `src/analyze/discover.zig`, `src/analyze.zig`, `src/main.zig`.
- Commits reachable from HEAD: `414a515`, `b5562b3`.
- Commits measured from the plan start `5555ed4`: `git rev-list --count 5555ed4..HEAD` = 2 before this SUMMARY commit.

---
*Phase: 03-function-discovery-and-indirect-sites*
*Completed: 2026-12-16*
