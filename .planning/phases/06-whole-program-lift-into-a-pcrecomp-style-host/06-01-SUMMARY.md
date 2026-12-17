---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 01
subsystem: lift
tags: [whole-program, dispatch, recomp32, tracer, zig, c-host]
status: complete

requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: recomp32 profile, emitModule, corpus harness and native oracle
provides:
  - "lift <exe> --all: one command writes the whole-program tree for every analyzed function start"
  - "units/unit_0000.ll, recomp_dispatch.c, recomp_funcs.h, manifest.txt (image.exe when the base moves)"
  - "test/lift/whole_host.c: minimal host for whole-program output"
affects: [06-02 (import and manual resolve chain), 06-03 (trap lowering), 06-04 (unit splitting), 06-08 (thotd integration)]

actuals:
  tokens: 9154      # chars/4 over the realized diff (36,618 chars, ae61eee..1e20468)
  tasks: 2
  commits: 2

tech-stack:
  added: []
  patterns:
    - "Writer layer separate from emitter: lift.zig analyses and emits, lift/whole.zig lays out files and formats C and manifest"
    - "Dispatch table and funcs header written from one sorted, unique VA list"

key-files:
  created:
    - src/lift/whole.zig
    - test/lift/whole_host.c
  modified:
    - src/lift.zig
    - src/lift/corpus.zig
    - src/main.zig

key-decisions:
  - "--all is an option of lift, exclusive with --function; one of them is required (exit 2 otherwise)"
  - "dispatch C includes recomp_types.h and uses recomp_dispatch_entry_t, so the compiler checks it against the pinned header"
  - "recomp_funcs.h includes only <stdint.h>, not recomp_types.h"
  - "writeAtomic moved from lift.zig to lift/whole.zig; the --function path behaves the same"

patterns-established:
  - "Whole-program manifest: fixed key order, no paths or clock, mode=whole, lists functions/units/dispatch/funcs"

requirements-completed: [INT-01]

coverage:
  - id: D1
    description: "lift --all writes units/unit_0000.ll, recomp_dispatch.c, recomp_funcs.h and manifest.txt for the two-function fixture"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: dispatch sorted, unique, equal to the declared set"
        status: pass
  - id: D2
    description: "dispatch table sorted ascending, unique, and equal to the functions declared in recomp_funcs.h"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: dispatch sorted, unique, equal to the declared set"
        status: pass
  - id: D3
    description: "output compiles with zig cc, links with whole_host.c, and the entry matches the native oracle"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#whole: fixture output links and agrees with the native oracle"
        status: pass
  - id: D4
    description: "lift --function behaviour and every Phase 4 test unchanged"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "zig build test (all pre-existing tests)"
        status: pass

duration: n/a
completed: 2026-12-17
---

# Phase 6 Plan 01: whole-program tracer (`lift --all`) Summary

**`lift --all` writes units, a sorted dispatch table in C, a funcs header and a manifest; the output links with a minimal host and matches the native oracle on the entry function.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints.
- Commits: 47f5b37 (Task 1), 1e20468 (Task 2).

## Accomplishments

- `lift <exe> --all --out <dir> [--base <va>] [--config <toml>]` runs the existing analysis, rebases the copy, and emits every analyzed function start into one module with `emitModule`, the same emitter the corpus uses.
- `src/lift/whole.zig` writes the four files through atomic renames. It also writes `image.exe` when the base moved, as the single-function path does.
- The dispatch table is sorted ascending and unique, and uses `recomp_dispatch_entry_t` from `recomp_types.h`. `recomp_funcs.h` is generated from the same list.
- `test/lift/whole_host.c` provides the recomp32 globals, a binary-search `recomp_lookup`, NULL manual and import lookups, `recomp_is_import = NULL`, `pe_recomp_unresolved` (prints, exits 3) and `pe_recomp_trap` (prints, exits 4).

## Files written (exact names)

| Path under `<out>` | Content |
|---|---|
| `units/unit_0000.ll` | the emitModule text for all starts (one unit in this plan) |
| `recomp_dispatch.c` | includes `recomp_types.h` and `recomp_funcs.h`; `recomp_dispatch_table[]` of `{ 0x<VA8>u, sub_<VA8> }`; `recomp_dispatch_count`; `recomp_entry_va` |
| `recomp_funcs.h` | `#pragma once`, `#include <stdint.h>`, `void sub_<VA8>(void);` per start, `extern const uint32_t recomp_entry_va;` |
| `manifest.txt` | `manifest_version, tool, zig, input_sha256, profile=recomp32, mode=whole, original_image_base, linked_image_base, delta, highlow_applied, entry, functions, units, dispatch, funcs, image_written` |
| `image.exe` | only when the delta is not zero |

## Verification

Commands run (scratch cache directories under the session scratchpad, never the repo):

| Run | Result |
|---|---|
| Baseline, before any change: `zig build test --summary all` | 356 passed, 11 skipped, 367 total; exit 0 |
| After Task 1: `zig build test --summary all` | 359 passed, 11 skipped, 370 total; exit 0 |
| After Task 2, with `PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32` | **361 passed, 11 skipped, 372 total; exit 0** |
| After Task 2, without the variable (default) | 360 passed, 12 skipped, 372 total; exit 0 |

The new tests:
- `whole: dispatch sorted, unique, equal to the declared set`: passes in both configurations.
- `whole: fixture output links and agrees with the native oracle`: passes with the variable set (264 vectors agree, entry 0x00401010). Without it, it reports `skipped: PE_RECOMP_RECOMP32_DIR not set` and counts as skipped.
- Three unit tests in `whole.zig` (`sortedUnique`, dispatch text, funcs header): pass.

CLI usage checks against `zig-out/bin/pe-recomp`:
- `lift x --all --function 0x401000`: exit 2, "exclusive".
- `lift x` (neither): exit 2, "--function or --all is required".
- `lift x --all --all`: exit 2, "given more than once".

Grep checks from the plan: `"--all"` appears in `src/lift.zig` (1); `recomp_dispatch_table` appears in `src/lift/whole.zig` (1).

## Deviations from Plan

### Decisions taken where the plan left a choice

**1. Two-function fixture built in the test, not the 128-case corpus image.**
- **Found during:** Task 2.
- **Issue:** `buildFixture` has 128 cases, and analysis with no config would give more starts than the two the plan names.
- **Fix:** `buildWholeFixture` in `corpus.zig` assembles a 2-function PE with the same bytes as `add_11_ret` (0x00401000) and `call_direct_add11` (0x00401010). The caller is the entry point. Analysis finds the callee through the call clue.

**2. The link test needs `PE_RECOMP_RECOMP32_DIR`.**
- **Issue:** the plan's dispatch C includes `recomp_types.h`, which is not in this repository. The link cannot compile without the pinned header.
- **Fix:** the test follows the repository's existing interop convention. It reads the variable and returns `error.SkipZigTest` when unset, so default runs report it as skipped, not passed.

**3. `pe_recomp_trap` signature.**
- The plan says only "a stub that exits 4". I chose `void pe_recomp_trap(uint32_t va)`. Plan 06-03 owns the real ABI and may change it.

**4. `writeAtomic` moved.** It now lives in `lift/whole.zig`, and `lift.zig` aliases it. This avoids a `lift.zig` ↔ `whole.zig` import cycle. The `--function` path's behaviour is unchanged.

**5. Usage text.** The `lift` usage line in `lift.zig` and the top-level usage in `main.zig` now read `(--function <hexVA> | --all)`.

**6. Output default.** `--all` uses the same default `--out` as `--function` (`src/recomp/gen`, gitignored). It is not refused without `--out`.

### Known limits of this plan (not defects against the plan)

- **One unit only.** The 400-function split is plan 06-04. Every start goes into `units/unit_0000.ll`.
- **Refusal still aborts the module.** Any refused form in any analysed function makes `lift --all` fail, as `--function` does. Per-instruction traps are plan 06-03.
- **Only the two-function fixture was run.** I did not run `lift --all` on the thotd image. Its refusals would fail the module, so that run is not expected to succeed yet.
- **Import and manual resolve chain not emitted.** `recomp_lookup` is the only resolve call (plan 06-02).

## Issues Encountered

None blocking. The first full run after Task 2 passed without a fix.

## Self-Check

- [x] `src/lift/whole.zig` exists; `test/lift/whole_host.c` exists.
- [x] Commits `47f5b37` and `1e20468` exist on `gsd/phase-4-integer-flag-and-control-flow-lifting`.
- [x] Full suite green with a scratch cache, both with and without `PE_RECOMP_RECOMP32_DIR`.
- [x] No game bytes committed: the fixtures are the test's own byte sequences.
- [x] `.planning/state.json` and `.planning/ROADMAP.md` were not staged or committed by this plan.

## Self-Check: PASSED
