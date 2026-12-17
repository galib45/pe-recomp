---
phase: 04-integer-flag-and-control-flow-lifting
plan: 08
subsystem: lift
tags: [lift, recomp32, determinism, lint, rebase, shifted-base, negative-control, thotd, native-oracle]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "recomp32 lifter, corpus of 128 cases, native oracle and harness (plans 01-07); decoder flag masks (plan 07); build-time rebase and the lift CLI with --base (RT-01, plans 02-04)"
provides:
  - "Determinism tests: module text, zig cc object and CLI sub_*.ll and manifest.txt are byte-identical across two runs; the CLI test checks the repository gains no entry"
  - "lintFinding: whole-word poison-keyword lint (nsw nuw exact inbounds nneg disjoint samesign) and target-line lint, comment lines skipped; used by the corpus test, the module test and the CLI output"
  - "src/lift/game_test.zig: env-gated thotd tests for 0x00426E68 and 0x0047694C at the linked base, and 0x00426E68 at 0x10000000 and 0x20000000 with a negative control"
  - "Synthetic shifted-base test (corpus.zig) with a negative control; the fixture's absolute operands are HIGHLOW sites"
  - "Shared runners in corpus.zig: buildHarness, buildOracle, runTool, requireAgree, firstDiff, liftModuleText"
affects: [Phase 5 (x87 is refused by name; the shared runners are reused), Phase 6 (whole-program dispatch and the host boundary; manifest fields checked here)]

# Actuals (chars/4 over the realized diff 86cc0d7..acd7fb6, src only)
actuals:
  tokens: 12863
  tasks: 3
  commits: 3

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "A shifted-base run: lift at the new base (rebased copy), run the harness and the native oracle on that image at the same base, and check the rebased native result equals the linked native result"
    - "A negative control skips one HIGHLOW fixup and requires the run to differ from the native result; a fault by SIGSEGV counts, any other signal fails the test"
    - "Game-derived files go to a scratch directory under TMPDIR that the test creates (with a random name) and deletes; the game file is read only"

key-files:
  created:
    - src/lift/game_test.zig
  modified:
    - src/lift/corpus.zig
    - src/main.zig

key-decisions:
  - "Shifted-base fixture: the base fixture's .reloc carries a HIGHLOW site for each absolute operand (12 fields: disp32 of .data reads, the call through a .data cell, the table jump's disp32, and the immediates that name code or data) plus the unresolved slot and the four table dwords. The block is 44 bytes (17 entries plus one zero ABSOLUTE pad). Delta 0 runs are unchanged, so the 128-case corpus result is the same."
  - "Flag masks for thotd are derived from Zydis, not typed in: a bit is compared unless some instruction in the function leaves it undefined (the intersection over the writers' defined flags). 0x00426E68 gives 0x0C5 (CF PF ZF SF; shl by three leaves OF and AF undefined). 0x0047694C gives 0x001 (CF only; imul, sar and shl by a count above one leave the others undefined). The derived value is asserted equal to the recorded constant."
  - "The derivation is the plan's rule over all instructions in the function, not a path analysis. In these two straight-line functions every writer reaches ret. The result is narrower than a path analysis would give: 0x0047694C compares CF only, so the sbb carry-in is checked through the result and CF, not through SF, ZF, PF or OF."
  - "Negative control result: skipping the disp32 site makes the unrebased read miss every mapped section, so the lifted harness dies by SIGSEGV at both bases (synthetic and thotd). The test accepts SEGV, a nonzero exit, or a line difference, and rejects any other signal or a matching result. A value-level difference needs a mapped unrebased address; none exists for these sites."
  - "The lint test for emitted text uses the same lintFinding as the CLI output. The poison test in corpus.zig now calls it, so one rule covers both."
  - "game_test.zig follows the plan: unset PE_RECOMP_GAME prints `skipped: PE_RECOMP_GAME not set` and the test passes; a set variable naming an unreadable file fails. (analyze.zig's own gated test skips in that case; this file fails. The difference is deliberate, to match the plan.)"
  - "The CLI lift of a function that is not the entry uses a config seed ([seeds] functions); the config VA is in linked coordinates and the CLI shifts it by the delta."

patterns-established:
  - "The corpus fixture is the source of truth for absolute operands: buildFixture derives the HIGHLOW sites from the case names and offsets in abs_operand_fields, so adding a case with an absolute operand means adding one row"
  - "Each gated test computes its scratch paths from the scratch directory it creates, and deletes the tree in defer"

requirements-completed: [LIFT-01, RT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "Output is deterministic at the module text, object and CLI sub_*.ll and manifest levels; the object is identical across two zig cc runs"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: two runs give byte-identical module text and object file; two CLI runs give byte-identical sub_*.ll and manifest, and add no repository file"
        status: pass
      - kind: integration
        ref: "scratch CLI run on thotd: 0x00426E68 and 0x0047694C, two runs each: .ll, manifest and zig cc object identical"
        status: pass
    human_judgment: false
  - id: D2
    description: "No emitted line carries a poison-generating keyword outside comments, and no line is a target triple or datalayout"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig: lift corpus: lint flags a banned word or a target line in code, and not in a comment"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig: lifted corpus output has no poison-generating keyword (lintFinding over the corpus module); the CLI sub_*.ll and manifest.txt are linted too"
        status: pass
      - kind: integration
        ref: "temporary injection of `add nsw` into the emitted corpus text: lift corpus: lint: nsw on line 1 of the corpus module; the test failed (then reverted)"
        status: pass
    human_judgment: false
  - id: D3
    description: "thotd 0x00426E68 and 0x0047694C at the linked base match the native CPU on every vector, with flag masks derived from the decoder"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/game_test.zig: thotd: 0x00426E68 and 0x0047694C at the linked base match the native CPU on every vector (env-gated)"
        status: pass
    human_judgment: false
  - id: D4
    description: "The shifted-base property: a function reading through an absolute address lifted at 0x10000000 and 0x20000000 matches the native oracle on the rebased image; the rebased native result equals the linked result; the manifest records both bases and the delta"
    requirement: "RT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: a case reading through an absolute address matches the native oracle at shifted bases (synthetic, always run)"
        status: pass
      - kind: integration
        ref: "src/lift/game_test.zig: thotd: 0x00426E68 at shifted bases 0x10000000 and 0x20000000 matches the native CPU (env-gated)"
        status: pass
    human_judgment: false
  - id: D5
    description: "Negative control: skipping one HIGHLOW fixup changes the lifted result at both bases, synthetic and thotd"
    requirement: "RT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: negative control b10000000 and b20000000 (skipped site RVA 0x11E3): SEGV, a difference"
        status: pass
      - kind: integration
        ref: "src/lift/game_test.zig: negative control 10000000 and 20000000 (skipped site RVA 0x26E71): SEGV, a difference"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 3
plan_head_before: 86cc0d7
plan_head_after: acd7fb6
status: complete
---

# Phase 4 Plan 08: Determinism, lint, thotd leaf functions and the shifted-base property

**The phase's output claims are now tests: byte-identical output on repeated runs, a poison-keyword lint that is shown to fail, thotd 0x00426E68 and 0x0047694C matching the native CPU at the linked base, and thotd 0x00426E68 matching it at 0x10000000 and 0x20000000 with a negative control that skips one fixup and changes the result. The default run is 298 passing with 8 env-gated skips; the thotd-gated run is 364 passing with 1 skip (the existing gamebios oracle test, which needs PE_RECOMP_ORACLE_EXE).**

## Performance

- **Tasks:** 3 of 3 complete
- **Task commits:** 3 (`949197c`, `327fcd0`, `acd7fb6`)
- **Duration:** not measured

## Accomplishments

- **Task 1 (determinism and lint):** `corpusModule` lifts the 128 cases; the test lifts them twice and compiles each module with `zig cc -c -O2 -Wno-override-module` (identical objects, 70,672 bytes). `lintFinding` checks every non-comment line for the seven banned words and for target lines. A CLI test lifts case 0 twice at the default base and compares `sub_10001000.ll` and `manifest.txt`; it also checks `git status --short` before and after and fails on any new entry.
- **Task 2 (thotd at the linked base):** `game_test.zig` lifts `0x00426E68` and `0x0047694C` through the CLI at `--base 0x00400000`, builds the harness and the oracle, and runs 264 vectors against the game file (read only). Both match the native CPU on every vector.
- **Task 3 (shifted base):** the fixture's absolute operands are HIGHLOW sites. A synthetic test (`movzx eax, [0x402010]`) and a thotd test (`0x00426E68`) each lift at `0x10000000` and `0x20000000`, run the lifted code and the native oracle on the rebased image at that base, check the manifest, and check that the rebased native result equals the linked native result. Each has a negative control that skips the disp32 fixup.

## Derived flag masks (task 2)

The masks are computed by `derivedMask` from Zydis's per-instruction undefined flags over the function's bytes, then asserted equal to the recorded constants.

| Function | Bytes | Mask | Flags compared | Why the others are excluded |
|----------|-------|------|----------------|-----------------------------|
| 0x00426E68 | 21 | 0x0C5 | CF PF ZF SF | `shl eax, 3` (count above one) leaves OF and AF undefined |
| 0x0047694C | 72 | 0x001 | CF | `and`, `imul`, `sar` and `shl` leave AF, PF, ZF, SF or OF undefined |

The rule is the plan's (intersection over the writers' defined flags), applied to every instruction in the function, not only to those that reach `ret`. In these two functions every writer reaches `ret`. A path analysis would keep more bits; this rule keeps fewer. The result is sound but narrow: 0x0047694C checks the sbb carry-in through CF only.

## Negative-control results (task 3)

- **Synthetic, both bases:** the skipped site is RVA `0x11E3` (the disp32 of the `movzx` at case VA `0x4011E0`, offset 3). The lifted harness dies by SIGSEGV: the unrebased address `0x402010` is outside every mapped section at the new base.
- **thotd, both bases:** the skipped site is RVA `0x26E71` (the disp32 of `mov eax, [eax+0x5CED64]`, the first table read in `0x00426E68`). The lifted run dies by SIGSEGV for the same reason.

Both negative controls produce a difference, so the shifted-base comparison can fail. The difference is a crash rather than a changed value, because no mapped address exists for these sites. A value-level negative control would need a different site.

## Manifest values

- Synthetic (asserted by the test): `original_image_base=0x00400000`, `linked_image_base=0x10000000`, `delta=0x0fc00000`; and `linked_image_base=0x20000000`, `delta=0x1fc00000`.
- thotd at the default base (CLI, scratch run): `original_image_base=0x00400000`, `linked_image_base=0x10000000`, `delta=0x0fc00000`, `highlow_applied=50632`, `function=0x00426e68->0x10026e68`, `image_written=1`.

## Injected-keyword lint failure (observed)

With `  %inj = add nsw i32 1, 2` concatenated in front of the emitted corpus text, the module-text test failed with:

```
lift corpus: lint: nsw on line 1 of the corpus module
error: ... 'lift.corpus.test.lift corpus: two runs give byte-identical module text and object file' failed: ... return error.LintFailed;
```

The injection was then reverted and the suite rerun green.

## Verification

Default cache, after task 3 (`zig build test --summary all`), exit 0:

```
Build Summary: 5/5 steps succeeded; 298/306 tests passed (8 skipped)
test success
+- run test 298 pass, 8 skip (306 total) 13s
```

The 8 skips are the env-gated tests (`PE_RECOMP_GAME` unset). The corpus line is unchanged: `lift corpus: 128 cases, 33792 vectors, harness and native oracle agree`.

Final run, fresh cache, with the thotd gate (`zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe --summary all --cache-dir /tmp/claude-1000/cache-04-08-final`), exit 0:

```
lift corpus: 128 cases, 33792 vectors, harness and native oracle agree
lift corpus: negative control b10000000: skipped site at RVA 0x000011E3: the lifted run faults (SEGV), a difference from the native result
lift corpus: shifted base b10000000: lifted matches the native oracle on the rebased image, 264 vectors; the rebased native result equals the linked result
lift corpus: negative control b20000000: skipped site at RVA 0x000011E3: the lifted run faults (SEGV), a difference from the native result
lift corpus: shifted base b20000000: lifted matches the native oracle on the rebased image, 264 vectors; the rebased native result equals the linked result
lift corpus: module text 626850 bytes and object 70672 bytes identical across two runs
lift corpus: CLI sub_10001000.ll (5370 bytes) and manifest.txt identical across two runs
thotd 0x00426E68: lifted matches the native CPU on 264 vectors (mask 0xC5)
thotd 0x0047694C: lifted matches the native CPU on 264 vectors (mask 0x1)
thotd 0x00426E68 negative control 10000000: skipped site at RVA 0x00026E71: the lifted run faults (SEGV)
thotd 0x00426E68 at 10000000: lifted matches the native CPU on the rebased image (264 vectors); rebased native equals linked native
thotd 0x00426E68 negative control 20000000: skipped site at RVA 0x00026E71: the lifted run faults (SEGV)
thotd 0x00426E68 at 20000000: lifted matches the native CPU on the rebased image (264 vectors); rebased native equals linked native
Build Summary: 5/5 steps succeeded; 364/365 tests passed (1 skipped)
test success
```

The one skip is `oracle: gamebios.dll BEGTEXT full compare`, which needs `PE_RECOMP_ORACLE_EXE` (unset here), as in plan 07.

CLI checks on thotd (outside the test, `zig build -Doptimize=ReleaseSafe` then `pe-recomp lift`, output in the session scratchpad, not in the repo):

- `0x00426E68` and `0x0047694C` at `--base 0x00400000`, two runs each: `.ll`, `manifest.txt` and the `zig cc -c -O2` object are byte-identical; objects are 1,520 and 2,216 bytes.
- Poison keywords outside comments: 0 for both. Target or datalayout lines: 0 for both.

Repository state after the runs: `git status --short` shows only the pre-existing untracked `.planning/state.json`. The game file's mtime is unchanged. No `pe-recomp-game-*` scratch directory is left in `/tmp`.

## Task Commits

1. **Task 1: determinism and output lint** — `949197c` (test). Module text and object determinism, CLI determinism with the repository check, `lintFinding`.
2. **Task 2: thotd at the linked base** — `327fcd0` (test). `game_test.zig`, the shared runners in `corpus.zig`, `main.zig` registration.
3. **Task 3: shifted base with the negative control** — `acd7fb6` (test). HIGHLOW sites in the fixture, the synthetic and thotd shifted-base tests, `Ran.signal`.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Missing critical] The fixture's absolute operands had no HIGHLOW sites**
- **Found during:** Task 3
- **Issue:** a rebase of the corpus fixture would not move its disp32 operands, so the shifted-base test could not pass for a correct reason.
- **Fix:** `buildFixture` writes one HIGHLOW entry per absolute operand (generated from `abs_operand_fields`), plus the unresolved slot's immediate and the four table dwords. The block is padded to four bytes. Delta-0 runs are unaffected; the 128-case corpus still agrees.
- **Files:** `src/lift/corpus.zig`
- **Commit:** `acd7fb6`

**2. [Rule 1 - Bug] Leaked `allocPrint` results in the shifted-base test**
- **Found during:** Task 3 first run
- **Fix:** each allocation is now held in a variable with a `defer`.
- **Files:** `src/lift/corpus.zig`

### Plan-scope notes

- **Plan said "a fixture variant with a .reloc section."** I added the sites to the base fixture instead of a second fixture. Every existing test uses the same image, and the new entries are inert at delta 0.
- **Negative control is a crash, not a value difference** (see above). The plan asked for "a diff"; the test accepts SEGV, a nonzero exit, or a line difference, and fails on any other signal or on a matching result.
- **"Never inside the repository tree" for game files.** The thotd tests write under a directory they create in `TMPDIR` (or `/tmp`) and delete afterwards. The synthetic tests use `testing.tmpDir`, which lives under `.zig-cache` (git-ignored); their output is not game-derived.
- **Unset / unreadable `PE_RECOMP_GAME`.** Unset prints the skip message and passes, as the plan says. An unreadable file fails. `analyze.zig` skips in that case; the plan's "matching analyze.zig" is not what that file does, and I followed the plan's stated behaviour.
- **Thotd flag masks** are the plan's intersection rule over all instructions in the function, not a path analysis (see above).
- **The second thotd table read** (RVA 0x26E78) is not skipped. One skipped site is enough to prove the test can fail.
- **`Ran` gained a `signal` field** so the negative control can tell a fault from a nonzero exit.

**Total deviations:** 2 auto-fixed (one missing-critical, one bug). **Impact:** none on the plan's claims; the negative control is weaker than a value diff, and that is recorded above.

## Issues Encountered

- Tasks 1 and 2 passed on their first suite run. Task 3's first run failed on a leak in the test's own allocations (fixed). Its negative control was then tightened to accept a signal only when it is SEGV, and the suite was rerun green.
- The planned temporary `nsw` injection (Task 1) was the one deliberate failure; it was reverted before the commit.
- `zig build test` still prints `failed command: ... --listen=-` on success. This is the build runner's listen-mode note; the exit status is 0.
- `zig build test` does not install `zig-out/bin/pe-recomp`. `zig build -Doptimize=ReleaseSafe` was run before the CLI checks.

## Open Issues (not fixed here; the plan's known list)

1. **Diagnostics print the emitted VA** (plan 02 open item). Unchanged.
2. **`relocs.walkBlocks` OutOfMemory for a non-file-backed relocation directory** (plan 02 open item). Unchanged.
3. **Non-8 flag kinds trap** (`llvm.trap` in `emitEntryUnpack`). Unchanged; Phase 6.
4. **Import thunks are refused by name** (plan 05 open item). Unchanged; Phase 6.
5. **DF is not published through FK_EFLAGS** (plan 06 open item). Unchanged; Phase 6 must decide whether DF crosses the host boundary.
6. **Zydis data exemptions** for OF after by-one shifts, AF after SBB, and shl by a zero count. Listed in `corpus.zig`; unchanged.
7. **Negative-control shape:** the shifted-base negative control produces a fault, not a value difference, because no mapped address exists for those sites (above).

## Threat Flags

None beyond the plan's threat model. Game-derived files are written only to the scratch directory the test creates and deletes; the game file is opened read-only (T-04-20). Every negative control in this plan is required to produce a difference (T-04-19).

## Known Stubs

None.

## Self-Check: PASSED

- Commits exist and are ancestors of HEAD: `git rev-list --count 86cc0d7..HEAD` = 3 (`949197c`, `327fcd0`, `acd7fb6`).
- Files exist: `src/lift/game_test.zig`, `src/lift/corpus.zig`, `src/main.zig`.
- Acceptance: `grep -c 'skip_site' src/lift/game_test.zig src/lift/corpus.zig` = 1 and 1; `grep -c 'samesign' src/lift/corpus.zig` = 1; `grep -c 'PE_RECOMP_GAME' src/lift/game_test.zig` = 6; `git status --short` lists no `.ll`, `.exe` or `.o` file.
- Final suite on a fresh cache with the thotd gate set: exit 0, 364 of 365 pass, one skipped (env-gated, named above).
