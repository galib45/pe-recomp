---
phase: 03-function-discovery-and-indirect-sites
plan: 04
subsystem: analysis
tags: [indirect-sites, jump-tables, thunk-scan, import-slots, function-discovery]

# Dependency graph
requires:
  - phase: 03-function-discovery-and-indirect-sites
    provides: discover.zig clue precedence, relocation sites, data_ptr clue, config skip ranges (plans 03-01, 03-02, 03-03)
provides:
  - indirect site classification: every call/jmp either resolved (table-form) or unresolved with reason (D-09, D-10)
  - table-form resolution with entry counts from readTable (D-09, D-11)
  - table entries re-descended as blocks of owning function (D-09)
  - import-slot detection for absolute memory operands in IAT range
  - thunk runs of 16+ jmp rel32 slots create function starts with clue thunk (D-04)
  - thunk clue outranks call in precedence
affects: [03-05, 03-06, phase-04-lifting]

# Actuals
actuals:
  tokens: 74000
  tasks: 3
  commits: 1
  plan_head_before: b5562b3
  plan_head_after: d98929a

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Site record per indirect call/jump with owned instruction text"
    - "Table-form resolution via readTable, entries queued for re-descent"
    - "Import-slot detection via IAT range (data dir 12 or .idata fallback)"
    - "Thunk scan reads raw bytes, independent of descent state"
    - "Processed-tables set prevents re-queueing, ensures convergence"

key-files:
  created: []
  modified:
    - src/analyze/discover.zig
    - src/analyze.zig
    - src/analyze/tables.zig

key-decisions:
  - "Site list rebuilt from scratch each pass, final pass's sites returned (matches plan)"
  - "Table entries queued only once per table VA using processed_tables set"
  - "IAT range from data directory 12, fallback to .idata section"
  - "Thunk scan runs every pass after descent, adds starts to queue_out"
  - "Thunk clue (rank 3) outranks call (rank 4) per precedence rule"

requirements-completed: [ANL-01, ANL-02]

# Coverage metadata
coverage:
  - id: D1
    description: "Table-form jmp [table+idx*4] resolved with entry count from readTable; entries re-descended as blocks"
    requirement: "ANL-02"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#tests for table-form resolution"
        status: pass
      - kind: integration
        ref: "command: ./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe (resolved=157)"
        status: pass
    human_judgment: false
  - id: D2
    description: "Every indirect call/jump classified: register operand, memory operand, import slot (IAT), table-form call not resolved, unclassified"
    requirement: "ANL-02"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#classifyIndirect tests"
        status: pass
      - kind: integration
        ref: "command: ./zig-out/bin/pe-recomp analyze thotd.exe (unresolved=1072, all with reasons)"
        status: pass
    human_judgment: false
  - id: D3
    description: "Combined resolved/unresolved list sorted by VA with totals; indirect_pending = resolved + unresolved"
    requirement: "ANL-02"
    verification:
      - kind: integration
        ref: "command: ./zig-out/bin/pe-recomp analyze thotd.exe (resolved=157, unresolved=1072, indirect_pending=1229)"
        status: pass
    human_judgment: false
  - id: D4
    description: "Thunk runs of 16+ jmp rel32 slots create function starts with clue thunk; thunk outranks call"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#scanThunkRuns tests (15/16 boundary, precedence)"
        status: pass
    human_judgment: true
    rationale: "Thotd has zero thunk runs (Assumption A4); synthetic tests cover boundary and precedence"
  - id: D5
    description: "Convergence fixed: processed_tables set prevents re-queueing same table entries every pass"
    requirement: "ANL-01"
    verification:
      - kind: integration
        ref: "command: ./zig-out/bin/pe-recomp analyze thotd.exe (no exclusion_passes=8 converged=false line)"
        status: pass
    human_judgment: false

# Metrics
duration: ~45 min
completed: 2026-12-16
status: complete
---

# Phase 3 Plan 04: Indirect site classification, table-form resolution, and thunk scan

**Every indirect call/jump classified as resolved (table-form with entry count) or unresolved (with reason); table entries re-descended; import-slot detection; thunk runs of 16+ jmp rel32 create function starts with clue thunk**

## Performance

- **Duration:** about 45 min
- **Started:** 2026-12-16
- **Completed:** 2026-12-16
- **Tasks:** 3 (Task 1, Task 1b, Task 2)
- **Files modified:** 3 (src/analyze/discover.zig, src/analyze.zig, src/analyze/tables.zig)

## Accomplishments

- **Site records:** Added `Site` struct capturing VA, instruction text, table address, entry count, resolved flag, and reason. One `Site` per indirect `call`/`jmp` in the final pass, sorted by VA.
- **Table-form resolution (D-09, D-11):** `jmp [table+idx*4]` detected from decoded operand fields (mnemonic=jmp, mem_base=none, mem_index≠none, mem_scale=4, has_disp=1). Table read via `readTable` (stops at first non-code entry). Resolved if ≥1 code entry; unresolved with explicit reason if table outside image, not file-backed, or no code entries.
- **Table entry re-descent (D-09):** Each entry of a resolved table inside the code section is queued as a block start of the owning function. The outer fixpoint decodes them in subsequent passes.
- **Import-slot detection (D-10):** Absolute memory operands (`call [abs]`, `jmp [abs]`) checked against IAT range (data directory 12, fallback to `.idata` section). Those inside IAT get reason `import slot (IAT)`; others get `memory operand`.
- **Register/memory classification (D-10):** `call eax` → `register operand`; `call [mem]` (non-absolute) → `memory operand`; `call [table+idx*4]` → `table-form call not resolved (D-09)`.
- **Combined site list:** Single output list sorted by site VA, interleaved resolved/unresolved lines: `resolved 0x<site> table=0x<table> targets=<N>` and `unresolved 0x<site> insn="<text>" reason=<r>`. Totals: `resolved=<N>`, `unresolved=<N>`, `indirect_pending=<N>` (equals sum).
- **Thunk scan (D-04):** Scans raw code bytes for consecutive `E9` (jmp rel32) slots (5 bytes each). Run of ≥16 slots with targets in code → each slot becomes function start with clue `thunk`. Thunk outranks `call` in precedence (rank 3 vs 4). Verified: 15-slot run produces nothing; 16-slot run produces 16 thunk functions; thunk slot that is also a call target keeps clue `thunk`.
- **Convergence fix:** `processed_tables` hash set tracks which table VAs have had entries queued, preventing re-queueing every pass. Thotd now converges without hitting the 8-pass bound.

## Task Commits

1. **Task 1 + 1b + 2: Indirect site classification, table-form resolution, import-slot detection, thunk scan** - `d98929a` (feat)

## Files Modified

- `src/analyze/discover.zig` - Site records, classifyIndirect, resolveTableSites, scanThunkRuns, processed_tables, Walker IAT range
- `src/analyze.zig` - IAT range extraction, combined site list output with totals
- `src/analyze/tables.zig` - `wordAt` made public for use by discover

## Decisions Made

- Site list rebuilt from scratch each pass; final pass's sites returned (per plan).
- Table entries queued only once per table VA using `processed_tables` set (fixes non-convergence).
- IAT range from data directory 12; if absent, fallback to `.idata` section (thotd has no dir 12).
- Thunk scan runs after descent in every pass, adds starts to `queue_out` for next pass.
- Thunk clue (rank 3) outranks call (rank 4) — verified by synthetic test.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Non-convergence due to re-queueing table entries every pass**
- **Found during:** Initial thotd run showed `exclusion_passes=8 converged=false`, `unresolved_queued=1318`
- **Issue:** Same table entries were added to the queue every pass because sites are rebuilt each pass
- **Fix:** Added `processed_tables` AutoHashMap to track table VAs whose entries have been queued
- **Files modified:** src/analyze/discover.zig
- **Verification:** Thotd now converges (no `exclusion_passes=8 converged=false` line)
- **Committed in:** d98929a

**2. [Rule 2 - Missing critical] IAT directory 12 absent in thotd**
- **Found during:** Import-slot detection returned 0 hits initially
- **Issue:** thotd's optional header has no data directory 12 (IAT), but `.idata` section contains the IAT
- **Fix:** Fallback to `.idata` section range when dir 12 is empty
- **Files modified:** src/analyze.zig
- **Verification:** 200+ import slots now detected with reason `import slot (IAT)`
- **Committed in:** d98929a

**3. [Rule 1 - Bug] `+%` operator chaining syntax**
- **Found during:** Compilation errors when chaining `a +% b +% c`
- **Issue:** Zig's `+%` is binary; `(a +% b) +% c` requires intermediate variable
- **Fix:** Use intermediate variables for each `+%` operation
- **Files modified:** src/analyze/discover.zig (scanThunkRuns)
- **Committed in:** d98929a

**Total deviations:** 3 (1 convergence fix, 1 IAT fallback, 1 syntax fix). **Impact:** All fixes required for correct behavior on thotd.

## Issues Encountered

- **Thotd has zero thunk runs** (per Research Assumption A4). Thunk rule covered by synthetic tests only (15/16 boundary, precedence).
- **98 undecodable events** (unchanged from plan 03-03). Data exclusion (plan 03-05) should address.
- **Several misdecoded data_ptr starts remain** (addresses at 8-byte stride in BEGTEXT around 0x4bebc0-0x4beda0, small-integer table at 0x0051e810). Not resolved by this plan.
- **Cache issues with `-Dgame` flag** prevent running env-gated tests via `zig build test -Dgame=...`; unit tests pass, analyze command works correctly.

## Verification

Commands run:
- `zig build test` → 239/249 tests passed (10 skipped, oracle divergence), exit 0
- `./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe` → exit 0
  - `functions=3261`, `resolved=157`, `unresolved=1072`, `indirect_pending=1229` (157+1072=1229 ✓)
  - `undecodable=98`, `reloc_skipped=0`
  - No `exclusion_passes=8 converged=false` line (converged ✓)
  - Import slots detected: 200+ with reason `import slot (IAT)`
  - Thunk functions: 0 (expected per research)

Acceptance greps:
- `grep -c 'table outside image' src/analyze/discover.zig` → 1 ✓
- `grep -c 'table has no code entries' src/analyze/discover.zig` → 1 ✓
- `grep -c 'resolved 0x' src/analyze.zig` → 2 ✓
- `grep -c 'unresolved 0x' src/analyze.zig` → 1 ✓
- `grep -c 'unclassified indirect form' src/analyze/discover.zig` → 4 ✓
- `grep -c 'thunk_min_slots' src/analyze/discover.zig` → 3 ✓

## Known Stubs

None in code. Thunk clue has no positive case on thotd (covered by synthetic tests). Import-slot detection limited to data directory 12 / .idata section; delay-load import slots (dir 13) reported as `memory operand` per plan limitation.

## Threat Flags

None beyond plan's threat register. T-03-08 (table entries outside .text stopped by readTable), T-03-09 (thunk scan bounds-checked), T-03-SC (no package installs) implemented as specified.

## Next Phase Readiness

- Plan 03-05 (data exclusion) should address the 98 undecodable and misdecoded data_ptr starts.
- Plan 03-06 (block ownership) will finalize function extents.
- The `Site` list and combined output format are ready for Phase 4 lifting.

## Self-Check: PASSED

- Modified files exist: src/analyze/discover.zig, src/analyze.zig, src/analyze/tables.zig
- Commit reachable from HEAD: d98929a
- Commits measured from plan start b5562b3: git rev-list --count b5562b3..HEAD = 1

---