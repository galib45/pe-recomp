---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 03
subsystem: lift
tags: [whole-program, trap, refusal, cfg, recomp32, zig, c-host]

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "lift --all, dispatch C, funcs header, whole_host.c (plan 01); resolve chain and dispatch-miss continuation (plan 02)"
provides:
  - "lift --all: a refused instruction, or a CFG refusal at one instruction, is a logged terminal trap at its own VA; the module still builds"
  - "pe_recomp_trap(i32 va, ptr reason) call plus unreachable at each trap; reason constants are the refuse.zig texts"
  - "Entry flag-kind guard in whole mode calls pe_recomp_trap with the kind value and the reason 'entry flag kind'"
  - "<out>/refusals.txt: one line per trap, `0x<VA8> <unit file name> <reason>`, sorted by VA then unit; manifest key traps=<count>"
  - "Function mode (lift --function, Phase 4 harness) unchanged: same output, still refuses with exit 1 and writes no file"
affects: [06-04 (unit splitting), 06-06 (runtime reports), 06-08 (thotd integration)]

actuals:
  tokens: 15376     # chars/4 over the realized diff (61,504 chars, 3947fa5..72e3014)
  tasks: 2
  commits: 3        # MEASURED: git rev-list --count 3947fa5..HEAD (one extra test commit)

tech-stack:
  added: []
  patterns:
    - "Refusal diagnostic (refuse.Diag) written at the refusal and read by the emitter; function mode prints it, whole mode traps at it"
    - "Trap as a CFG terminator: a trapped VA is never decoded, its block ends before it, nothing past it is queued"
    - "Per-function rounds: a whole-mode refusal adds one trap and the CFG and emission run again; only the round that emits without a refusal is kept"

key-files:
  created: []
  modified:
    - src/lift/refuse.zig
    - src/lift/x86.zig
    - src/lift/ir.zig
    - src/lift/cfg.zig
    - src/lift/emit.zig
    - src/lift/flags.zig
    - src/lift/profile_recomp32.zig
    - src/lift.zig
    - src/lift/whole.zig
    - src/lift/corpus.zig
    - test/lift/whole_host.c

key-decisions:
  - "Trap granularity is per instruction and terminal (D-03). The trap is the block terminator; the lifted prefix before it is lowered, the path after it is not emitted."
  - "Trap constants are named @.trap.<function VA8>.<k>, not by the trap VA. Overlapping functions can trap at the same instruction (thotd: 1220 overlap-excluded starts), so the trap VA alone would collide. The trap VA is in the call argument."
  - "refusals.txt has one line per trap, i.e. per (function, trapped VA) pair. The same instruction trapped in two functions gives two lines, and traps= counts those lines."
  - "Every CFG refusal except out-of-memory and internal inconsistency traps at the VA it names (cfg.Error). TooLarge traps at the function entry, since its VA is the function start."
  - "The entry kind guard passes the kind value as the first argument (as the plan says) and logs it with reason 'entry flag kind'. It is not a refusal, so it is not listed in refusals.txt."
  - "Function mode is the default and is the only path the Phase 4 tests reach. Output is byte-identical (see Verification)."

patterns-established:
  - "emitModule(...) keeps its Phase 4 signature; whole-program emission is emitModuleWhole(..., unit, traps, err)"
  - "Tests that need real output run lift --all through runWholeLift and read the files back"

requirements-completed: [INT-01]

coverage:
  - id: D1
    description: "A refused instruction in whole mode is a trap at its own VA; the prefix before it is lowered; nothing after it is emitted"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: a refused instruction is a trap at its own VA; the prefix before it is lowered and nothing after it is"
        status: pass
      - kind: unit
        ref: "src/lift/corpus.zig#whole: an x87 instruction traps at its own VA, and the instructions before it are lowered"
        status: pass
  - id: D2
    description: "Each row of the refuse.zig table (38 rows, plus bt) produces a trap whose constant carries the row's reason"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: each refusal row becomes a trap whose constant carries the row's reason"
        status: pass
  - id: D3
    description: "A CFG refusal at one instruction becomes a trap at that VA, and the module still builds"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: a CFG refusal becomes a trap at the instruction it names, and the module still builds"
        status: pass
      - kind: unit
        ref: "src/lift/cfg.zig#cfg trap: a trapped instruction ends its block, and nothing past it is decoded"
        status: pass
      - kind: unit
        ref: "src/lift/cfg.zig#cfg trap: a trapped jump target is a block of its own, with no instructions"
        status: pass
  - id: D4
    description: "The trapped unit links with the test host and the run stops with a logged trap line (env-gated)"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#whole: a trapped instruction stops the host with status 4 and logs its VA and reason"
        status: pass
  - id: D5
    description: "refusals.txt is sorted, complete, and matches the manifest traps= count"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: refusals.txt lists each trap with VA, unit and reason, and the manifest counts them"
        status: pass
  - id: D6
    description: "lift --all exits 0 and writes refusals.txt; lift --function on the same fixture exits 1 and writes nothing"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift.zig#lift --all: a refused instruction exits 0 and writes refusals.txt; --function on the same fixture exits 1 and writes nothing"
        status: pass
  - id: D7
    description: "Function mode output unchanged; Phase 4 refusal tests unchanged and passing"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "snapshot of lift --function over 68 thotd starts, before and after (see Verification)"
        status: pass
      - kind: unit
        ref: "zig build test (existing lift refuses ... tests, unmodified)"
        status: pass

duration: n/a
completed: 2026-12-17
status: complete
---

# Phase 6 Plan 03: per-instruction traps in whole-program output Summary

**`lift --all` turns each refused instruction into a logged, terminal trap at its own VA and still builds the unit; the lifted prefix before the trap is kept, `refusals.txt` lists every trap, and `--function` keeps the Phase 4 refusal unchanged.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints. Plan-level tests added: 9.
- Commits: 3ce98d2 (Task 1, trap mode), 83475b8 (Task 2, refusals.txt and manifest), 72e3014 (test: all 38 table rows). Task 1 was amended once to fix a joined line in `whole.zig`; the hash above is the amended one.

## Accomplishments

- **Refusal diagnostic.** `refuse.Diag` (VA and fixed reason) is written at every refusal (x86 lowering, the branch checks in `emit.zig`). Function mode still prints and stops. Whole mode turns it into a trap.
- **Trap terminator in the CFG.** `cfg.Options.traps` lists trapped VAs. A trapped instruction is never decoded and no successor is queued from it; its block ends before it with `Term.trap`. A trap block can be empty when the trap is the block's first instruction.
- **Emitter.** Whole mode emits `call void @pe_recomp_trap(i32 <va>, ptr @.trap.<fVA8>.<k>)` then `unreachable`, with a module-level reason constant from the refusal text. `declare void @pe_recomp_trap(i32, ptr) noreturn` is added to whole-mode units only.
- **Round loop.** `lift.zig: emitOne` builds the CFG and emits the function. On a whole-mode refusal it adds one trap and runs the CFG and emission again. Only the round that emits without a refusal is kept, so the trapped path really stops at the trap. A CFG refusal (except out-of-memory and internal inconsistency) is trapped at the VA it names.
- **Entry-kind guard.** In whole mode `flags.emitEntryUnpack` calls `pe_recomp_trap(kind, "entry flag kind")`. Function mode keeps `llvm.trap`, so the Phase 4 harness still sees SIGILL.
- **`refusals.txt` and manifest.** `lift --all` writes `<out>/refusals.txt` (one `0x<VA8> unit_NNNN.ll <reason>` line per trap, sorted by VA then unit; empty when no traps) and `traps=<count>` after `units=` in `manifest.txt`.
- **Test host.** `test/lift/whole_host.c` takes the reason pointer and prints `trap 0x<VA8> <reason>`, then exits 4.

## Observed on the thotd image (scratch, not the user's tree)

Whole-program lift of a copy of `work/thotd_nocd.exe` (no config, no thotd seeds, base `0x00400000`), run in scratch:

| Measurement | Value |
|---|---|
| `lift --all`, rc | 0, 33 s |
| functions in the unit (`define`) | 3261 |
| trap blocks (`refusals.txt` lines, `traps=`) | 1887 |
| distinct trapped VAs | 1764 |
| functions containing at least one trap | 1529 |
| unit size | 83 MB; `zig cc -c -O0` accepts it (rc 0, 7.8 s) |

Trap reasons (lines in `refusals.txt`):

| Reason | Lines |
|---|---|
| x87 (Phase 5) | 1208 |
| segment override cs is not supported yet | 347 |
| undecodable (CFG) | 82 |
| segment register move | 74 |
| BCD (not in Phase 4 set) | 38 |
| trap instruction (Phase 6) | 27 |
| port I/O | 22 |
| fs or gs segment (Phase 9 TEB) | 17 |
| system or segment instruction | 14 |
| Phase 4 has no use site | 12 |
| far control transfer | 9 |
| not in the Phase 4 instruction set | 8 |
| direct call to a non-function-start (CFG) | 7 |
| interrupt flag | 5 |
| rep prefix on a non-string instruction | 4 |
| 8- and 16-bit divide (Phase 4 deferred) | 3 |
| SSE or MMX (later phase) | 2 |
| segment override ss is not supported yet | 2 |
| 16-bit address size | 2 |
| switch table outside the code section (CFG) | 1 |
| jump target outside the code section (CFG) | 1 |
| 16-bit push is not supported yet | 1 |
| 16-bit pop is not supported yet | 1 |

The five polygon writers (`0x0058830D`, `0x005894EC`, `0x00589E40`, `0x0058AB88`, `0x0058B5AC`) each contain a trap. The entry path of the thotd unit, run under `whole_host` with a single entry vector, stops at `trap 0x00587EF4 segment register move` and exits with status 4. That is the first trapped VA on the game's own path, as the research predicted for the first run. No Win32 shims are bound in this test host, so the path shown is the lifted code alone.

Synthetic fixture (test): a 3-instruction `mov eax, 0; hlt; ret` lifts to `mov`, the trap at 0x00401005, `unreachable`, and nothing after the trap. The two-function fixture gives `refusals.txt` = `0x00401010 unit_0000.ll trap instruction (Phase 6)` and `0x00401025 unit_0000.ll port I/O`, with `traps=2`.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Trap constant name uses the function VA, not the trap VA**
- **Found during:** Task 1 design.
- **Issue:** The plan names the constant `@.trap.<VA8>.<k>`. Overlapping functions can trap at the same instruction, so two trap blocks would define the same name in one module (thotd analysis reports 1220 overlap-excluded starts).
- **Fix:** `@.trap.<function VA8>.<k>`, with `<k>` the trap's number in that function. The trap VA is the call argument, as the plan says.
- **Files modified:** `src/lift/emit.zig`, `src/lift/flags.zig`
- **Commit:** 3ce98d2

**2. [Rule 1 - Bug] Amended Task 1 commit**
- **Found during:** Task 2 setup.
- **Issue:** Removing the `traps` field from `whole.Program` in the Task 1 state joined two lines (`rebased: rebase.Rebased,};`). It compiled, but it was sloppy.
- **Fix:** Amended the Task 1 commit with the corrected line, so 3ce98d2 has the clean version.
- **Commit:** 3ce98d2 (amended)

### Decisions taken where the plan left a choice

**3. One refusals.txt line per trap (function, trapped VA).** The same instruction trapped in two functions gives two lines. The thotd run has 1887 lines for 1764 distinct VAs. `traps=` counts lines.

**4. The round loop rather than a single pass.** A trapped instruction changes the CFG (its successors are not decoded). Instead of predicting refusals in a first pass, the code adds each trap as it is found, rebuilds the CFG, and emits again. Each round adds one trap, so the loop ends. A function with many traps costs one rebuild per trap. On thotd the whole run took 33 s.

**5. Every CFG refusal kind traps, not only the ones the plan named.** Undecodable bytes, a call to a non-start, a jump or switch out of the code, and `TooLarge` (trapped at the function entry, since its VA is the function start) all trap. Out-of-memory and the internal inconsistency error do not. Undecodable (82 lines) and the two out-of-code cases show up in the thotd run.

**6. Entry-kind trap is not in refusals.txt.** It is a guard on the entry's kind word, not a refused instruction, so it does not count as a trap record.

**7. Function mode is identical by construction, and checked on a sample.** The function-mode path changed only in how output is buffered (per function, then appended). See Verification.

### Known limits (not defects against the plan)

- `ss:` override and `fs:`/`gs:` stay traps; the flat `cs:` lowering and the Watcom setjmp are plan 07, 08 and 09 work.
- Unit splitting (400 functions per unit) is plan 06-04. `lift --all` still writes one unit, so `unit_0000.ll` is the only unit name in `refusals.txt`.
- The thotd run above used no thotd seeds or config, so its function set and trap counts are not the thotd build's. Plan 06-08 measures the configured run.
- Three files were not `zig fmt` clean at HEAD (`lift.zig`, `corpus.zig`, `x86.zig`). I did not reformat them, to keep the diff to real changes.

## Threat Flags

None. The trap reasons are fixed strings, and `refusals.txt` holds only VAs and reasons (T-06-07 holds). The trap path adds no new trust boundary, and the CFG bound (`max_instructions`) still applies to every round (T-06-06).

## Verification

Commands and results (zig 0.17.1, scratch cache `/home/galib/.cache/pe-recomp-p03`):

| Run | Result |
|---|---|
| Baseline at 3947fa5, `zig build test` (fresh cache) | 365 passed, 12 skipped, 377 total; exit 0 |
| Baseline at 3947fa5, `PE_RECOMP_RECOMP32_DIR` set | 366 passed, 11 skipped, 377 total; exit 0 |
| Final 72e3014, `zig build test` (unset) | **373 passed, 13 skipped, 386 total; exit 0** |
| Final 72e3014, `PE_RECOMP_RECOMP32_DIR` set | **375 passed, 11 skipped, 386 total; exit 0** |

The 9 new tests: 8 unit tests (one of them env-gated, the trap run, which skips when the variable is unset) and 1 CLI test. Unset adds 8 passes and 1 skip; set adds 9 passes. The `failed command` lines in the logs are the test runner echoing the existing Zydis/Capstone stderr, as in the baseline.

Other checks named by the plan:
- `grep -c pe_recomp_trap src/lift/emit.zig` = 3 (plan: at least 1)
- `grep -c refusals.txt src/lift/whole.zig` = 5 (plan: at least 1)
- The Phase 4 refusal tests (`lift refuses ...`, `x86: ... refused by name`) are unmodified and pass.

Function-mode byte identity (the plan's "function mode output is byte-identical"):
- Baseline binary built at 3947fa5 and the 06-03 binary were run on the same 68 function starts of the thotd image (every 48th `analyze` start, `--function`, `--base 0x00400000`, so no `image.exe`).
- Compared after normalizing the output directory name: 35 `.ll` files, all manifests, all stdout and stderr, and all exit codes (35 ok, 33 refused with exit 1) are identical. 0 differences.

Whole-mode end to end:
- `zig cc -c` on the full thotd unit: rc 0.
- Linked with `whole_host.c` and the dispatch, the entry vector ran to `trap 0x00587EF4 segment register move` with exit status 4.

## Self-Check: PASSED

- [x] Commits 3ce98d2, 83475b8 and 72e3014 exist on `gsd/phase-4-integer-flag-and-control-flow-lifting`.
- [x] Full suite green with a non-default cache (unset and set).
- [x] `.planning/ROADMAP.md` (already modified before this plan) and `.planning/state.json` were not staged or committed.
- [x] `/home/galib/recomp-builds/thotd-recomp` not modified; its runtime headers were read only (via `PE_RECOMP_RECOMP32_DIR`).
- [x] No game bytes committed. The thotd image copy and the thotd outputs are in `/home/galib/.cache/pe-recomp-p03` (outside the repo), to delete when no longer needed.
