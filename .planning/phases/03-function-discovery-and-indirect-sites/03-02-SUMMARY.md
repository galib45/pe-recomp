---
phase: 03-function-discovery-and-indirect-sites
plan: 02
subsystem: analysis
tags: [relocations, highlow, data-pointers, function-discovery, config, seeds, cli]

# Dependency graph
requires:
  - phase: 03-function-discovery-and-indirect-sites
    provides: discover.zig clue precedence, Walker, rejections, analyze wiring (plan 03-01)
provides:
  - highlowSites(): sorted HIGHLOW site RVAs, sharing the countRelocations block walk
  - data_ptr clue from relocation-marked words in non-executable sections, with D-02 rejections
  - seed and entry clues from the config, with rejections outside .text
  - analyze --config <file> in any argument order; reloc_skipped count
affects: [03-03, 03-04, 03-05, 03-06, phase-04-lifting]

# Actuals (#2632): no estimate in the plan, so no actuals block is recorded.

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Relocation walk as one visitor-driven function (walkBlocks): countRelocations and highlowSites cannot disagree on sites"
    - "Discover takes an Inputs struct; optional sources default to empty so a source is disabled by omission"
    - "Data words: every site is counted in exactly one of data_ptr, rejection, reloc_skipped, or the executable-section skip (plan 03-03)"

key-files:
  created:
    - .planning/phases/03-function-discovery-and-indirect-sites/03-02-SUMMARY.md
  modified:
    - src/pe/relocs.zig
    - src/analyze/discover.zig
    - src/analyze.zig
    - src/main.zig

key-decisions:
  - "D-02 volume: RESOLVED (user default): list every. Each out-of-.text relocated word is one rejected line; no per-section summary."
  - "highlowSites uses the same walkBlocks loop as countRelocations; its length equals highlow_total (thotd: 50632, asserted in the env-gated test)"
  - "Function gained a `from` field: the calling instruction for call, the data word's address for data_ptr, 0 for entry and seed. The clue's source is kept with the winning clue."
  - "Config-named rejections print from=0x00000000 (no instruction named them)"
  - "A malformed relocation block makes analyze exit 1 with the relocs reason. The relocation table is untrusted; the plan gave no rule, so a silent skip was not chosen"
  - "analyze prints reloc_skipped=N after undecodable=N. Plan 03-06 owns the final order"
  - "Data-pointer candidates are added in (VA, from) order, so output does not depend on site order"

patterns-established:
  - "Pattern 1: a site in an executable section is skipped by the data pass and not counted; plan 03-03 classifies it with the table-run exclusion"
  - "Pattern 2: a stored VA is tested with offsetOf (code range) before any section lookup; the section lookup only chooses the rejection reason"

requirements-completed: [ANL-01]  # Copied verbatim from the plan. ANL-01 stays open until every plan that declares it has a SUMMARY and the ready-ids gate runs; this plan does not mark it complete on its own.

# Coverage metadata (#1602)
coverage:
  - id: D1
    description: "highlowSites returns sorted HIGHLOW site RVAs whose length equals highlow_total; the thotd site count is 50632"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/pe/relocs.zig#highlowSites (A1) (A2) and the env-gated thotd relocation test"
        status: pass
      - kind: unit
        ref: "src/pe/relocs.zig#highlowSites on an image without a relocation directory is empty"
        status: pass
    human_judgment: false
  - id: D2
    description: "A relocated .data word stored as a VA inside .text makes that target a data_ptr function (B1); precedence over call with one function per VA (B4)"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (B1) and (B4)"
        status: pass
    human_judgment: false
  - id: D3
    description: "A relocated word whose stored VA is outside .text is one rejection with its address, from and reason; a stored VA in no section is listed with reason data pointer outside any section, not dropped (B2, B3); a site with no readable target is counted in reloc_skipped (B5)"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze/discover.zig#discover (B2) (B3) (B5)"
        status: pass
    human_judgment: false
  - id: D4
    description: "Config seeds and entry points join the starts with clues seed and entry; a seed outside .text is a rejection with reason seed outside .text; --config works in any order; an invalid config prints nothing to stdout"
    requirement: "ANL-01"
    verification:
      - kind: unit
        ref: "src/analyze.zig#analyze (4) (5) (6) (7); src/analyze/discover.zig#discover (7)"
        status: pass
    human_judgment: false
  - id: D5
    description: "thotd analyze run: data-pointer starts and their effect on the function set (functions=1901, data_ptr=945, rejected=20063 of which 20059 are data words outside .text, reloc_skipped=0, undecodable=74)"
    requirement: "ANL-01"
    verification:
      - kind: other
        ref: "command: ./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe (exit 0)"
        status: pass
    human_judgment: true
    rationale: "The counts are checked against the research estimate (20,059 data words outside .text matches exactly). Whether the 945 data_ptr starts are real code, and why undecodable rose from 0 to 74, are not judged here. Data exclusion is plan 03-05 and block ownership is plan 03-06."

# Metrics
duration: ~12 min (approximate; first commit 21:29, last code commit 21:32, local +0600)
completed: 2026-12-16
status: complete
commits: 3
plan_head_before: debbe34398448c6c34585199abe9f4c141eadc66
plan_head_after: b5cf9fb65090d40bdba6c727381442ac4dc47347
---

# Phase 3 Plan 02: Relocation-marked data pointers and config seeds

**highlowSites (sorted HIGHLOW sites, count equal to highlow_total on thotd's 50632), data_ptr starts from data words into .text, D-02 rejections for every data word outside .text, and analyze --config seeds, with thotd running to 1901 functions and 20059 data-word rejections**

## Performance

- **Duration:** about 12 min (approximate)
- **Tasks:** 3 of 3 completed
- **Commits:** 3 for the plan's tasks, plus this SUMMARY commit
- **Files modified:** 4 source files, plus this SUMMARY

## Accomplishments

- `highlowSites` returns the sorted HIGHLOW site RVAs. It shares the `countRelocations` block walk (`walkBlocks`), so the two cannot disagree. The count equals `highlow_total`: 50632 on thotd, asserted in the env-gated test.
- Relocation-marked words in non-executable sections are read. A stored VA inside `.text` is a `data_ptr` start; the function's `from` is the word's address.
- Every other relocated word is a D-02 rejection, one `rejected` line with its address, `from` and reason: `data pointer outside .text`, or `data pointer outside any section` for a VA in no section. None is dropped.
- Config `seeds.functions` and `entry.points` join the starts with clues `seed` and `entry`. A target outside `.text` is a rejection (`seed outside .text`, `entry point outside .text`), not a fatal error.
- `analyze <exe> [--config <file>]` takes the option in any order. The config loads before any stdout output, so an invalid config leaves stdout empty and exits 1.

## Task Commits

1. **Task 1: D-02 volume decision recorded** - `ffe757c` (docs)
2. **Task 2 (Part A): highlowSites over the shared block walk** - `2e963da` (feat)
3. **Task 2 (Part B) and Task 3: data_ptr clue, D-02 rejections, --config seeds** - `b5cf9fb` (feat)

Tasks 2 (Part B) and 3 both change `src/analyze.zig`, and the discover signature that Task 2 changes is used by it. They are one commit, not two. See Deviations.

**Plan metadata:** this SUMMARY commit (docs). STATE.md, ROADMAP.md and REQUIREMENTS.md were not updated. See Issues Encountered.

## Files Created/Modified

- `src/pe/relocs.zig` - `walkBlocks` visitor; `highlowSites`; `countRelocations` now uses the visitor (behaviour unchanged); `relocImage`, `put32`, `put16`, `layoutOf` made `pub`; tests A1, A2, a no-directory test, a BlockSize 6 test, and the thotd site count
- `src/analyze/discover.zig` - `Inputs` struct; `Function.from`; `Analysis.reloc_skipped` and `skip_ranges`; `collectDataPointers`; `startOrReject`; reasons for seed, entry point and data words; tests (1) to (7) updated, plus B1 to B5
- `src/analyze.zig` - `--config` parsing; config load after the protection gate and before output; `highlowSites` passed to discover; `reloc_skipped=` output line; tests (1) to (7)
- `src/main.zig` - usage line `analyze <exe> [--config <file>]`
- `.planning/phases/03-function-discovery-and-indirect-sites/03-02-SUMMARY.md` - this file

## Decisions Made

- **D-02 volume: RESOLVED (user default): list every.** One `rejected` line per out-of-.text word; no per-section summary.
- `Function` gained a `from` field. The plan said the data pointer's site VA is the start's source, and no field existed for it. It is the calling instruction for `call`, the data word's address for `data_ptr`, and 0 for `entry` and `seed`. The `from` travels with the winning clue.
- Config-named rejections print `from=0x00000000`, since no instruction named them.
- A malformed relocation block makes `analyze` exit 1 with the `relocs` reason. The plan gave no rule here. A silent skip would drop sites, so it was not chosen.
- `reloc_skipped=N` prints after `undecodable=N`. Plan 03-06 owns the final line order.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] `[_]u8{0x90} ** 0x11` rejected by Zig 0.17.1 (test code)**
- **Found during:** Task 2 Part B (first test compile)
- **Issue:** the array-repeat form does not parse in this Zig.
- **Fix:** `var code: [0x11]u8 = undefined; @memset(&code, 0x90);`
- **Files modified:** src/analyze.zig, src/analyze/discover.zig
- **Commit:** b5cf9fb

**2. [Rule 1 - Bug] Local `base` shadowed a file-level test constant**
- **Found during:** Task 2 Part B (compile)
- **Fix:** Renamed the local in `Walker.offsetOf` to `lo`. No behaviour change.
- **Commit:** b5cf9fb

**3. [Rule 2 - Missing critical] `from` on `Function`**
- **Found during:** Task 2 Part B
- **Issue:** the plan asks for the site VA to be recorded as the data_ptr start's source, but `Function` had no source field.
- **Fix:** Added `from` (see Decisions). It is not printed; the output contract is unchanged.
- **Commit:** b5cf9fb

**4. [Plan adjustment] Tasks 2 Part B and 3 in one commit**
- **Issue:** both change `src/analyze.zig`, and the discover signature change that Task 2 needs is used there. Splitting them would leave HEAD unbuildable between the commits.
- **Fix:** `highlowSites` (relocs.zig) is its own commit, which builds on its own. The discover, analyze and main changes are one commit.
- **Commit:** 2e963da, b5cf9fb

**Total deviations:** 4 (2 test-build fixes, 1 missing field, 1 commit grouping). **Impact on plan:** No change to behaviour. The new field and the commit grouping are the only shape changes.

## Issues Encountered

- **Not done: state updates.** The workflow's `update_current_position`, `update_roadmap`, `update_requirements` and `final_commit` steps were not run. `.planning/STATE.md` already had an uncommitted change when this plan started (`M .planning/STATE.md`, plus untracked `.planning/state.json`). Running the state writers would mix more of that into this run, and committing STATE.md would commit it. ROADMAP.md progress and the ANL-01 ready-ids check are left for the orchestrator. ANL-01 is not marked complete by this plan.
- **Pre-existing, not changed:** `countRelocations` maps a relocation directory RVA outside every section to `error.OutOfMemory` (`relocs.zig`, `rvaToOffset ... orelse return error.OutOfMemory`). The plan asked for `countRelocations`' behaviour to stay the same, so it is kept. `analyze` therefore prints `rejected: out of memory` for that case. This is a misleading message and should be a `BlockInvalid`-style error in a later fix.
- **thotd undecodable rose from 0 to 74.** This is new in this plan: data_ptr starts reach bytes that do not decode as code. Not diagnosed per start here. Data exclusion (plan 03-05) is the planned fix.

## Measured thotd results

Command: `./zig-out/bin/pe-recomp analyze /home/galib/recomp-builds/thotd-recomp/game/thotd.exe` (exit 0)

| Line | Value | Plan 03-01 value |
|------|-------|------------------|
| functions | 1901 (call 955, data_ptr 945, entry 1) | 79 |
| rejected | 20063 | 0 |
| - `data pointer outside .text` | 20059 | n/a |
| - `data pointer outside any section` | 0 | n/a |
| - `call` / `jump target outside .text` | 4 | 0 |
| reloc_skipped | 0 | n/a |
| indirect_pending | 783 | 76 |
| undecodable | 74 | 0 |
| HIGHLOW sites (test, `highlowSites` length) | 50632 | n/a |

- The 20059 data-word rejections match the research estimate exactly.
- The four call/jump rejections (targets `0xde25872e`, `0xb6922f14`, `0x412b0ddf`, `0x01417e3e`) have values that do not look like code addresses. They come from decoding reached through data starts and are likely misdecodes. Not diagnosed here.
- `reloc_skipped=0` on thotd. The "outside any section" path is covered only by synthetic test B3.
- Function sizes are not validated against ground truth. Plan 03-06 owns that.

## Verification

- `zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe`: exit 0, **177/177 tests passed**, env-gated thotd test included (50632 sites).
- `grep -c 'pub fn highlowSites' src/pe/relocs.zig` → `1`
- `grep -c 'page_rva +% offset' src/pe/relocs.zig` → `2`
- `grep -c 'data pointer outside .text' src/analyze/discover.zig` → `2`
- `grep -c 'data pointer outside any section' src/analyze/discover.zig` → `2`
- `grep -c 'data_ptr' src/analyze/discover.zig` → `11`
- `grep -c 'seed outside .text' src/analyze.zig src/analyze/discover.zig` → `src/analyze.zig:2`, `src/analyze/discover.zig:1`
- `zig build && ./zig-out/bin/pe-recomp analyze <thotd> > out && grep -q '^functions=[0-9]*$' out` → exit 0, `functions=1901`
- Duplicate function VAs in the thotd output: 0. Function lines sorted by VA: yes.

## Self-Check: PASSED

- Created or modified files exist: this SUMMARY, `src/analyze/discover.zig`, `src/analyze.zig`, `src/pe/relocs.zig`, `src/main.zig`.
- Commits reachable from HEAD: `ffe757c`, `2e963da`, `b5cf9fb`.
- Commits measured from the ledger base `debbe34`: `git rev-list --count debbe34..HEAD` = 3 (before this SUMMARY commit).

## Known Stubs

None.

## Threat Flags

None beyond the plan's threat register. T-03-04 (`highlowSites` shares the `countRelocations` block loop and its BlockInvalid checks), T-03-05 (every data read goes through `rvaToOffset` and `off + 4 <= file.len`; failures are counted in `reloc_skipped`), and the config-as-data rule (config is read with `config.load` only) are implemented as the plan specified.

## Next Phase Readiness

- Plan 03-03 classifies sites in executable sections (the code-section HIGHLOW pass with table-run exclusion) and applies `skip_ranges`, which `Analysis` already carries.
- Plan 03-05 (data exclusion) should explain the 74 undecodable bytes and the four call/jump rejections on thotd before plan 03-06 fixes function extents.
- The `Inputs` struct is the single place to add candidate sources.

---
*Phase: 03-function-discovery-and-indirect-sites*
*Completed: 2026-12-16*
