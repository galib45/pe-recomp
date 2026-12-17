---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 04
subsystem: lift
tags: [whole-program, units, trap-stub, determinism, config, recomp32, zig]

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "lift --all, dispatch C, funcs header, manifest (plan 01); resolve chain (plan 02); per-instruction traps and refusals.txt (plan 03)"
provides:
  - "lift --all splits the analyzed starts into units of 400, ascending VA, units/unit_NNNN.ll"
  - "A start that cannot be built (outside code, TooLarge, inconsistent CFG) is a trap-stub at its entry; the module still builds"
  - "[output] extern_functions in the config: validated C identifiers, written to recomp_funcs.h in config order"
affects: [06-08 (thotd integration; uses the extern list and the configured run), 06-06 (runtime reports)]

actuals:
  tokens: 7494      # chars/4 over the realized diff (29,976 chars, HEAD src only)
  tasks: 2
  commits: 1        # see Deviations: both tasks share one commit

key-files:
  modified:
    - src/config/config.zig
    - src/lift.zig
    - src/lift/emit.zig
    - src/lift/whole.zig
    - src/lift/corpus.zig

key-decisions:
  - "Units hold 400 starts (the old lifter's SPLIT). Each unit is emitted with the full start list, so a call into another unit is a declared external."
  - "Trap-stubs are used for failures that are not a trap at one instruction: the start is outside the file-backed code, the CFG is TooLarge, or the CFG is inconsistent. The stub body is the entry trap and unreachable. The reason is the CFG diagnostic (TooLarge) or a fixed text."
  - "A stub is recorded in the trap list like any other trap, so refusals.txt and traps= count it."
  - "The code range is read once per function, before the CFG rounds. In function mode the behaviour is unchanged."
  - "Extern names are config data. The config checks them as C identifiers before any write (T-06-08); the header writer only prints them."

patterns-established:
  - "Trap-stub emitter (emit.emitTrapStub) shares the trap call text with trap blocks, so a stub and a trap block match the same test pattern."
  - "Multi-unit tests check byte identity by reading both runs' files and comparing them, not by comparing the generated text in memory."

requirements-completed: [INT-01]

duration: n/a
completed: 2026-12-17
status: complete
---

# Phase 6 Plan 04: units, trap-stubs, determinism and extern names Summary

**`lift --all` writes the analyzed starts in units of 400 in ascending VA order, turns a start that cannot be built into a logged trap-stub at its entry, and writes config-named extern declarations into `recomp_funcs.h`. Two runs give byte-identical output.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints.
- Commit: 9cc414e (both tasks, see Deviations).

## Accomplishments

- **Units.** `liftAll` splits the sorted starts into chunks of `whole.functions_per_unit` (400) and emits each chunk with `emitModuleWhole`. The full start list is passed as `starts`, so the CFG sees every function boundary. A call into another unit is declared by the existing `emitModuleBody` rule.
- **Trap-stubs.** `emitOne` reads the code range once. In whole mode a start outside the file-backed code becomes a stub, not a module failure. A CFG `TooLarge` or `Inconsistent` also becomes a stub. `emit.emitTrapStub` writes the reason constant `@.trap.<VA8>.0`, the header, `entry:`, `call void @pe_recomp_trap(i32 <va>, ptr @.trap.<VA8>.0)`, `unreachable`, and the footer. The stub is appended to the trap list.
- **Extern names.** `[output] extern_functions` parses as a list of C identifiers. A bad name fails with `config: <file>: output.extern_functions: extern name must be a C identifier`. `writeFuncsH` prints `void NAME(void);` after the function declarations, in config order.
- **Function set.** `--all` uses the analyze list with the config seeds, skip ranges and rebase shift. On the thotd image, `analyze` and `lift --all` both report 3261 functions.

## Observed counts

Fixtures (all in the test suite, not the thotd image):

| Fixture | Starts | Units | Functions (define) | Trap-stubs | Other traps |
|---|---|---|---|---|---|
| 401 starts, `call` into unit 1 | 401 | 2 (400, 1) | 401 | 0 | 0 |
| 4 starts, one jump out of the code | 4 | 1 | 4 | 0 | 1 (the jump, at its entry; a per-instruction trap, see Deviations) |
| 2 starts, one outside the image (unit-level) | 2 | 1 | 2 | 1 | 0 |

thotd image (`work/thotd_nocd.exe`, read only, no config, scratch output under `/home/galib/.cache/pe-recomp-p04`):

| Measurement | Value |
|---|---|
| `lift --all` rc | 0 |
| `functions=` in manifest | 3261 (equal to `analyze` without config) |
| `units=` | 9 (`unit_0000` 12.9 MB ... `unit_0008` 1.6 MB) |
| `traps=` (refusals.txt lines) | 1887 (same as plan 06-03) |
| trap-stubs | 0 (no start in this run is outside code, TooLarge or inconsistent) |
| each unit through `zig cc -c -O0 -w` | 9 of 9 rc 0 |
| two runs, `diff -r` of the whole output | identical |

## Verification

Test runs (zig 0.17.1, fresh caches under `/home/galib/.cache/pe-recomp-p04`, `TMPDIR` in the same folder):

| Run | Result |
|---|---|
| Baseline before changes, `PE_RECOMP_RECOMP32_DIR` unset | 373 passed, 13 skipped, 386 total; exit 0 |
| After the change, unset | **383 passed, 13 skipped, 396 total; exit 0** |
| After the change, `PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32` | **385 passed, 11 skipped, 396 total; exit 0** |

The set-run baseline is not re-measured in this session. Plan 06-03 recorded 375 passed, 11 skipped, 386 total for it.

The 10 new tests:
- config: `[output] extern_functions` parses in order; bad name (file and key); name starting with a digit; unknown key in `[output]`
- `funcs header: extern names follow the function declarations, in config order`
- `whole: four starts, one whose first jump leaves the code ...` (includes the analyze parity check: `functions=4` and each VA)
- `whole: 401 starts give units of 400 and 1 ...` (cross-unit `declare`, unit sizes, byte identity over six files, manifest key order)
- `whole: a start outside the file-backed code is a trap-stub at its entry ...`
- `whole: [output] extern_functions are declared in recomp_funcs.h ...`
- `whole: --out inside the input folder is refused before any write`

Other checks: `grep -c extern_functions src/config/config.zig` = 16; `grep -c unit_ src/lift/whole.zig` = 6.

## Deviations from Plan

### Decisions taken where the plan left a choice

**1. Both tasks in one commit.** The plan asks for a commit per task. Both tasks change `liftAll` and share the whole-program test helpers, so I did not split them. Commit 9cc414e holds the code and tests for both tasks.

**2. The manifest keys were not extended.** Task 2 lists `input`, `base`, `entry`, `functions`, `units`, `traps` as keys. The manifest already writes `input_sha256`, `original_image_base`, `linked_image_base`, `entry`, `functions`, `units` and `traps` in a fixed order. The plan also says not to write the input path. I added no keys. The key-order test checks `linked_image_base` < `entry` < `functions` < `units` < `traps`.

**3. A CFG refusal that names an instruction stays a per-instruction trap.** Plan 06-04's must-have says a CFG failure "other than a trap" becomes a stub. Plan 06-03 defines undecodable bytes, a direct call to a non-start, and a jump or switch out of the code as traps at the VA they name. I kept those. The four-start test's bad function is a jump out of the code as its first instruction. It traps at its entry, and its body keeps the entry prelude. It is not a pure stub.

**4. TooLarge changed from a trap to a stub.** Plan 06-03 traps TooLarge at the function start. Plan 06-04 wants a stub at the entry. The body is now the stub, and the `refusals.txt` line is the same.

**5. Cross-unit declare is checked for one callee.** The 401-start test checks `declare void @sub_00401194()` in unit 0 and `define` in unit 1. It does not scan every callee in every unit.

### Auto-fixed issues

None. Two test-only fixes came from the first run: a name clash (`u0` is a Zig primitive), and a manifest-order search that skipped the newline of the previous line.

### Known limits

- The thotd run used no config, so its function set and trap counts are the unconfigured ones. The configured run and the env-gated thotd test belong to plan 06-08.
- No trap-stub occurs on the thotd image. The stub path is covered only by the unit-level fixture.
- `.planning/STATE.md` and `ROADMAP.md` were not updated, and `.planning/state.json` was not touched. `ROADMAP.md` was already modified before this plan started.

## Self-Check

- [x] `src/config/config.zig`, `src/lift.zig`, `src/lift/emit.zig`, `src/lift/whole.zig`, `src/lift/corpus.zig` changed as described; commit 9cc414e exists.
- [x] Full suite green with a fresh cache, with and without `PE_RECOMP_RECOMP32_DIR`.
- [x] `thotd-recomp` not modified; its files were read (`work/thotd_nocd.exe`) and its runtime header was read through the env var.
- [x] No game bytes committed; the fixtures are the tests' own byte sequences. Scratch output under `/home/galib/.cache/pe-recomp-p04` was removed after the run.

## Self-Check: PASSED
