---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 05
subsystem: lift
tags: [whole-program, wrap, renderer-writers, config, recomp32, zig, c-host]
status: complete

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "lift --all, units, dispatch C, funcs header, manifest (plans 01, 04); per-instruction traps (plan 03)"
provides:
  - "config [wrap] functions = [VA, ...]: every unit that does not define a listed start calls __wrap_sub_<VA8> (direct calls, tail jumps and declares)"
  - "The unit that defines a wrapped start keeps define void @sub_<VA8>() and its own calls to it"
  - "recomp_dispatch.c names each wrapped start __wrap_sub_<VA8>; recomp_funcs.h declares sub_ and __wrap_sub_ for each"
  - "A wrap VA that is not a function start is a config error naming the file and wrap.functions; nothing is written"
affects: [06-08 (thotd integration: the five renderer writers go in [wrap]), 06-06 (runtime reports)]

plan_head_before: 86fdc25
plan_head_after: 78803c6

actuals:
  tokens: 8947      # chars/4 over the realized diff (35,787 chars, 86fdc25..78803c6)
  tasks: 2
  commits: 1        # code commit 78803c6; this SUMMARY is a second, docs-only commit

key-files:
  created:
    - src/lift/callee.zig
  modified:
    - src/lift/ir.zig
    - src/lift/profile_recomp32.zig
    - src/lift/whole.zig
    - src/lift.zig
    - src/config/config.zig
    - src/lift/corpus.zig

key-decisions:
  - "Naming rule: a call, tail or declare to start X names __wrap_sub_X when X is wrapped and this unit does not define X; otherwise sub_X. The rule is in callee.zig and nowhere else."
  - "The wrap set reaches the emitters through a field on ir.Writer (callees), set once per unit and copied into each round's writer. The emit.zig and x86.zig signatures are unchanged."
  - "The wrap list applies in whole-program mode only. Function mode (lift --function, the Phase 4 harness) has no wrap, and its output is unchanged."
  - "The wrap list is sorted ascending after the rebase shift, so the funcs header lists wrapped names in a fixed order. Duplicate VAs are a config error, not a merge."
  - "A wrap VA is validated against the analyzed starts after analysis and before any unit is emitted (the config is loaded before analysis, so the check cannot run earlier)."

patterns-established:
  - "Callee names come from one Namer (callee.zig). Calls, tails, declares and the dispatch writer all take their names from it."

requirements-completed: [INT-01]

coverage:
  - id: D1
    description: "A unit calls __wrap_sub_ for a wrapped start it does not define, in a direct call, a tail and a declare; its defining unit keeps sub_"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/callee.zig#callee: a wrapped start that this module does not define is __wrap_, the rest keep sub_"
        status: pass
      - kind: unit
        ref: "src/lift/profile_recomp32.zig#callee names: a wrapped callee this unit does not define is __wrap_sub_ in a call, a tail and a declare; its defining unit keeps sub_"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig#whole: a wrapped start is called as __wrap_sub_ from the unit that does not define it; its own unit keeps sub_"
        status: pass
  - id: D2
    description: "recomp_dispatch.c names wrapped starts __wrap_sub_; recomp_funcs.h declares both names"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#whole: a wrapped start is called as __wrap_sub_ from the unit that does not define it; its own unit keeps sub_"
        status: pass
  - id: D3
    description: "A wrap VA that is not a function start fails with the file and wrap.functions and writes nothing"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#whole: a wrap VA that is not a function start fails with the file and wrap.functions, and writes nothing"
        status: pass
      - kind: unit
        ref: "src/lift/whole.zig#firstUnknownWrap: null when every wrapped VA is a start, else the first one that is not"
        status: pass
  - id: D4
    description: "[wrap] functions parses; a repeated VA is refused at wrap.functions; an unknown key names the file"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/config/config.zig#config: [wrap] functions parses as the list of VAs, in order"
        status: pass
      - kind: unit
        ref: "src/config/config.zig#config: a repeated [wrap] VA fails at wrap.functions and is not merged"
        status: pass
      - kind: unit
        ref: "src/config/config.zig#config: an unknown key in [wrap] names file and wrap.key"
        status: pass
  - id: D5
    description: "The wrap list shifts with the rebase delta like the other config VA lists"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#whole: [wrap] functions shift with the rebase delta, as the other config VAs do"
        status: pass
  - id: D6
    description: "Output without a wrap list is byte-identical to the plan 06-04 tree"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "thotd whole-program lift, no config: baseline binary from 86fdc25 vs new binary; diff -r of the output tree and the log"
        status: pass

duration: n/a
completed: 2026-12-17
---

# Phase 6 Plan 05: `[wrap] functions`, the renderer-writer redirect as a generic option Summary

**A config `[wrap] functions` list makes every unit that does not define a listed start call `__wrap_sub_<VA8>` instead, in direct calls, tail jumps and declares. The defining unit keeps `sub_<VA8>`, and the dispatch table and funcs header name both. Without a list the output is byte-identical to plan 04.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints.
- Commits: 78803c6 (both tasks, see Deviations), then this SUMMARY.

## What was built

- **Naming rule (`src/lift/callee.zig`).** `Namer` holds the sorted wrap list and the unit's defined starts. `symbol` returns `__wrap_sub_<VA8>` when the VA is wrapped and not defined in this unit, otherwise `sub_<VA8>`.
- **Emitters.** `profile_recomp32.emitCall`, `emitTail` and `emitDeclare` take their callee name from `w.callees`. `emitModuleBody` sets `w.callees` to the unit's own starts, and `emitOne` copies it into each round's writer. The emitted text for a non-wrapped callee is unchanged.
- **Dispatch and header (`src/lift/whole.zig`).** `writeDispatchC` names every wrapped start `__wrap_sub_<VA8>` (the dispatch file defines nothing). `writeFuncsH` adds `void __wrap_sub_<VA8>(void);` after the function declarations, for each wrapped start.
- **Config (`src/config/config.zig`).** `[wrap] functions` is a list of VAs in the input's coordinates. A repeated VA fails at `wrap.functions`.
- **Shift and validation (`src/lift.zig`).** `ShiftedConfig` shifts the list by the rebase delta and sorts it. `liftAll` checks every wrapped VA against the analyzed starts before any unit is emitted. A miss prints `lift: config: <file>: wrap.functions: 0x<VA> is not a function start found by analyze` (the VA in the input's coordinates) and exits 1.

### Naming rule (for the thotd build)

For a callee start `X` in a unit `U` whose defined starts are `D`:

| Condition | Name in calls, tails, declares | Name in dispatch | Name in funcs header |
|---|---|---|---|
| `X` not wrapped | `sub_X` | `sub_X` | `sub_X` |
| `X` wrapped, `X` not in `D` | `__wrap_sub_X` (`declare` in `U`) | `__wrap_sub_X` | `sub_X` and `__wrap_sub_X` |
| `X` wrapped, `X` in `D` | `sub_X` (define in `U`, calls in `U` not redirected) | `__wrap_sub_X` | `sub_X` and `__wrap_sub_X` |

The thotd `capture.c` side (`__wrap_<writer>` definitions and `-D__real_<writer>=<writer>`, build.zig:137) is unchanged. The game's own build must define `__wrap_sub_<VA8>` for each wrapped start.

## Observed on thotd (scratch, read-only input)

Input: `work/thotd_nocd.exe`, no seeds config, `--base 0x00400000`. Outputs under `/home/galib/.cache/pe-recomp-p05` (deleted at the end).

| Measurement | Value |
|---|---|
| Plan 04 tree (baseline binary built from 86fdc25) vs new binary, no wrap list | `diff -r` of the output tree and of the log: identical. 3261 functions, 9 units, 1887 traps. |
| `[wrap] functions` = the five renderer writers | accepted (all five are starts, rc 0). 5 `define void @sub_<writer>`, 5 `__wrap_sub_` dispatch entries, 5 `__wrap_sub_` funcs declarations. `refusals.txt` identical to the no-wrap run. |
| Direct call sites to the five writers in the image (scan of the code sections, `call rel32` only) | 5, one per writer, at `0x0057D21E`, `0x0057D32C`, `0x0057D43A`, `0x0057D566`, `0x0057D68E`. |
| Wrap call sites emitted in the units | **0.** The five sites are in the function `sub_0057CCE0`, which has an x87 trap at `0x0057CD22` (`x87 (Phase 5)`), before the first writer call. Under the per-instruction trap policy (D-03), the code after that trap is not emitted. |

**What this means for plan 06-08:** the writer redirect is correct where the calls are emitted, but in this build the writers are not reached from `sub_0057CCE0` until x87 is lifted or that function's path is changed. The first title-screen run needs to show whether the writers are reached some other way (indirect calls are not in the scan).

## Verification

| Check | Result |
|---|---|
| `zig build test --summary all` with `PE_RECOMP_RECOMP32_DIR` unset (fresh cache) | **395 passed, 13 skipped, 408 total; exit 0** |
| `zig build test --summary all` with `PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32` (fresh cache) | **397 passed, 11 skipped, 408 total; exit 0** |
| Plan 06-04 baseline (from its SUMMARY, not re-run) | unset 383 / 13 / 396; set 385 / 11 / 396 |
| Delta | +12 passed in both modes: 3 callee, 1 profile, 3 corpus, 4 config, 1 whole. |
| `grep -c '__wrap_' src/lift/whole.zig` | 4 (plan: at least 1) |
| `grep -c 'wrap' src/config/config.zig` | 20 (plan: at least 1) |
| thotd dispatch C with the pinned header (`zig cc -c -I <recomp32> recomp_dispatch.c`) | rc 0 |
| thotd wrap run: all 9 units `zig cc -c -O0` | 9 of 9 rc 0 |
| `zig fmt --check` on the new and changed files that were formatted at HEAD | clean. `src/lift.zig` and `src/lift/corpus.zig` were already not clean at HEAD; the remaining hunks are in lines I did not touch. |

Not run: a link of the thotd units with the win32hle host. The host needs the game-side entries of plan 06-08, so only compile checks were done here. No thotd file was modified.

## Deviations from Plan

**1. One code commit for both tasks.** The plan asks for one commit per task. Both tasks change `liftAll`, `ShiftedConfig`, the config parser and the wrap tests, so they could not be committed separately without temporary edits. Commit 78803c6 holds both, as plan 06-04 did.

**2. The wrap set travels on the writer, not as a parameter.** The plan says to thread the set "through emitModule as an option". Function mode has no need for it, so the set is a field of `ir.Writer` (`callees`). Only `emitModuleWhole` gained a parameter (`wrapped`), and its three call sites were updated. `emitModule` is unchanged, and `emit.zig` is unchanged.

**3. `writeDispatchC` and `writeFuncsH` gained a `wrapped` parameter.** Their existing tests pass `&.{}`, so their expected text is unchanged.

**4. The shift test uses a relocated fixture.** The rebase refuses an image with no relocation directory (`image has no base relocation directory but the base changes`), and the two-function fixture has none. `buildWholeRelocFixture` is the same fixture with an empty `.reloc` block.

**5. Function mode ignores the wrap list.** `lift --function` does not read `[wrap]`, and the list is not validated there. The plan does not cover function mode.

**6. Byte identity was checked against the plan 06-04 binary, not a stored file.** The baseline binary was built from 86fdc25 and run on the thotd image. The new binary's output tree and log match it exactly.

**7. `zig build` in this environment has no `--global-cache-dir` option.** The cache location was set with `ZIG_GLOBAL_CACHE_DIR` and `--cache-dir`, both under `/home/galib/.cache/pe-recomp-p05`. Nothing was written to `/tmp`.

## Known limits

- The wrap check runs only in `lift --all`. The config is loaded before analysis, so a bad wrap VA cannot be caught earlier than the analyzed starts.
- The thotd finding above (no emitted writer call site) is an observation about this build, not a test failure.

## Self-Check

- [x] Commit 78803c6 exists and contains only the seven source files listed in key-files (`.planning/ROADMAP.md` and `.planning/state.json` were not staged).
- [x] Full suite green with a fresh cache, with and without `PE_RECOMP_RECOMP32_DIR`.
- [x] Output without a wrap list is identical to the plan 06-04 binary's output on the thotd image.
- [x] `/home/galib/recomp-builds/thotd-recomp` not modified.
- [x] No game bytes committed; the thotd outputs were scratch and are deleted at the end of the run.

## Self-Check: PASSED
