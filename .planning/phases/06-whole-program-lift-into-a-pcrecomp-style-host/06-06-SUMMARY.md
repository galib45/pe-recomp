---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 06
subsystem: lift
tags: [whole-program, runtime, unresolved-target, trap, trace-enter, recomp32, zig, c-host]
status: complete

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "lift --all, dispatch C, units, manifest (06-01, 06-04); resolve chain and miss continuation (06-02); per-instruction traps (06-03); [wrap] (06-05)"
provides:
  - "runtime/pe_recomp_rt.c: pe_recomp_unresolved (first miss per target with its caller, counts, exit summary, PE_RECOMP_STRICT_UNRESOLVED) and pe_recomp_trap (VA and reason, exit 4)"
  - "lift --all copies the runtime, embedded at build time, into every output folder as pe_recomp_rt.c"
  - "lift --all --trace-enter: one recomp_trace_enter(i32 va) call per function entry, declared only when the option is set"
affects: [06-08 (thotd integration links the output and the runtime; the title-screen run reads the stderr lines below), 06-09, 06-10]

plan_head_before: fffb6cc
plan_head_after: ad5c1e2

actuals:
  tokens: 9586      # chars/4 over the realized diff (38,342 chars, fffb6cc..ad5c1e2, source and tests only)
  tasks: 2
  commits: 2        # 1281594 (Task 1), ad5c1e2 (Task 2); the SUMMARY is a docs commit after them

tech-stack:
  added: []
  patterns:
    - "Runtime embedded through a generated WriteFiles folder: @embedFile cannot reach runtime/ from src/ (Zig 0.17.1: 'embed of file outside package path')"
    - "Trace hook as its own block between the kind check and the start block, so it runs once per entry and not on a back edge"

key-files:
  created:
    - runtime/pe_recomp_rt.c
    - test/lift/rt_driver.c
  modified:
    - build.zig
    - src/lift/whole.zig
    - src/lift/corpus.zig
    - src/lift/flags.zig
    - src/lift/profile_recomp32.zig
    - src/lift/emit.zig
    - src/lift.zig
    - src/main.zig

key-decisions:
  - "The runtime is generic: it needs only recomp_types.h (through -I) and g_cur_func, so it lives in pe-recomp and is copied into each output. The game's build compiles only its own output folder."
  - "The miss table is open addressing over 4096 fixed slots. A target is printed once, on its first miss; later misses are counted. A miss on a target that does not fit is counted in an overflow line. The overflow case does not count distinct targets (see Deviations)."
  - "PE_RECOMP_STRICT_UNRESOLVED exits 3 at the first miss, after its line and the exit summary. The default returns, as the header's RECOMP_ICALL does (plan 06-02, D-01)."
  - "pe_recomp_trap exits 4 and logs VA and reason on stderr. The harness exits 3 on a miss, so the two stay apart."
  - "--trace-enter needs --all (exit 2 otherwise). It is off by default, and with the option off the unit is byte-identical to plan 06-05 (see Verification)."
  - "The trace call sits in a block of its own (trace_<VA8>), not in the start block. A back edge to the start block would otherwise fire the hook on every loop iteration. The block runs after g_cur_func is stored and after the flags are read in, the order RECOMP_ENTER gives (recomp_types.h:1551)."

patterns-established:
  - "Header-dependent runtime tests are gated on PE_RECOMP_RECOMP32_DIR and print a skip line; the ungated test checks the copied file's bytes against runtime/pe_recomp_rt.c"

requirements-completed: [INT-01]

coverage:
  - id: D1
    description: "A dispatch miss logs its target VA and caller through pe_recomp_unresolved; repeats count; the summary prints at exit"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#runtime: the first miss per target logs its target and caller, later misses count, and the summary follows"
        status: pass
  - id: D2
    description: "Overflow past 4096 targets is counted and reported, not printed per target"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#runtime: more targets than the table holds are counted in an overflow line, not printed"
        status: pass
  - id: D3
    description: "PE_RECOMP_STRICT_UNRESOLVED exits 3 at the first miss, after its line"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#runtime: PE_RECOMP_STRICT_UNRESOLVED exits 3 at the first miss, after its line"
        status: pass
  - id: D4
    description: "pe_recomp_trap logs its VA and reason and exits 4"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#runtime: pe_recomp_trap logs its VA and reason and exits 4"
        status: pass
  - id: D5
    description: "The output folder carries pe_recomp_rt.c with the bytes of runtime/pe_recomp_rt.c"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: the output folder carries runtime/pe_recomp_rt.c with the same bytes as the repository file"
        status: pass
  - id: D6
    description: "The runtime compiles with zig cc -std=c11 -Wall -Werror against the pinned header"
    requirement: INT-01
    verification:
      - kind: build
        ref: "src/lift/corpus.zig#runtime: pe_recomp_rt.c compiles with zig cc -std=c11 -Wall -Werror against the pinned header"
        status: pass
  - id: D7
    description: "--trace-enter: one call per entry after g_cur_func and the flag read-in; declare once; no host global stored before the call"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: --trace-enter calls recomp_trace_enter once per entry, after g_cur_func and the flag read-in, and declares it once"
        status: pass
      - kind: integration
        ref: "thotd image, lift --all --trace-enter: 3261 calls for 3261 defines, 9 units each declare once, 9 of 9 units zig cc -c -O0"
        status: pass
  - id: D8
    description: "Ordering matches the header macro RECOMP_ENTER (env-gated read of recomp_types.h)"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#trace: the trace call follows the g_cur_func store and the flag read-in in the order RECOMP_ENTER gives"
        status: pass
  - id: D9
    description: "Without --trace-enter the output is byte-identical to plan 06-05 (unit hash, and the thotd tree)"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#whole: without --trace-enter the unit is byte-identical to the plan 05 output"
        status: pass
      - kind: integration
        ref: "thotd image: lift --all with the HEAD binary and with the new binary, diff -r: only pe_recomp_rt.c is new"
        status: pass
  - id: D10
    description: "--trace-enter without --all is a usage error"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#lift: --trace-enter needs --all"
        status: pass

duration: n/a
completed: 2026-12-17
---

# Phase 6 Plan 06: generic host reports and `--trace-enter` Summary

**`lift --all` writes a generic runtime (`pe_recomp_rt.c`) that logs each unresolved indirect target once with its caller and traps with their VA and reason; `--trace-enter` adds one `recomp_trace_enter` call per function entry, off by default, and with it off the output is unchanged from plan 06-05.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints.
- Commits: 1281594 (Task 1, runtime and copy), ad5c1e2 (Task 2, `--trace-enter`), then this SUMMARY.

## What was built

- **`runtime/pe_recomp_rt.c`.** Includes `recomp_types.h` (from the compile line's `-I`) and reads `g_cur_func`. Defines `pe_recomp_unresolved(uint32_t)` and `pe_recomp_trap(uint32_t, const char *)`.
- **Embedding (`build.zig`).** `runtime/pe_recomp_rt.c` is copied with a one-line wrapper into a generated `WriteFiles` folder, and the wrapper is an anonymous import `pe_recomp_rt`. `src/lift/whole.zig` writes `runtime.source` to `<out>/pe_recomp_rt.c` on every `lift --all` run.
- **`--trace-enter` (`lift.zig`, `emit.zig`, `flags.zig`, `profile_recomp32.zig`).** Adds a `trace_<VA8>:` block between the kind check and `b_<VA8>:`. The block calls `recomp_trace_enter(i32 <va>)` and branches to the start block. `declare void @recomp_trace_enter(i32)` is emitted only in units built with the option.

## Stderr line formats (the title-screen run reads these)

All lines go to stderr. Stdout is the game's.

| Line | When |
|---|---|
| `pe_recomp_unresolved: target 0x<VA8> from 0x<VA8>` | first miss on a target; the second VA is `g_cur_func` (the caller) |
| `pe_recomp_unresolved: <misses> misses, <distinct> distinct targets` | exit summary, printed by `atexit` once the first miss has happened |
| `pe_recomp_unresolved: <n> misses on targets past the 4096-slot table (not counted per target)` | exit summary, only when more than 4096 targets were missed |
| `pe_recomp_trap: 0x<VA8>: <reason>`, then exit 4 | a trapped instruction, or the entry kind guard (its VA is the kind word, reason `entry flag kind`) |

With `PE_RECOMP_STRICT_UNRESOLVED` set (non-empty), the first miss prints its line and the process exits 3. The summary then follows, reading `1 misses, 1 distinct targets`.

## Observed counts

Test counts, zig 0.17.1, fresh caches under `/home/galib/.cache/pe-recomp-p06`:

| Run | Passed | Skipped | Total |
|---|---|---|---|
| HEAD fffb6cc, `PE_RECOMP_RECOMP32_DIR` unset | 395 | 13 | 408 |
| HEAD fffb6cc, `PE_RECOMP_RECOMP32_DIR` set | 397 | 11 | 408 |
| After Task 1 (1281594), unset | 396 | 18 | 414 |
| After Task 1 (1281594), set | 403 | 11 | 414 |
| **After Task 2 (ad5c1e2), unset** | **399** | **19** | **418** |
| **After Task 2 (ad5c1e2), set** | **407** | **11** | **418** |

Exit 0 in every run listed. Unset adds 4 passes and 6 skips over HEAD: 5 header-gated tests skip, 1 gated test (RECOMP_ENTER order) skips, and 4 new tests pass. Set adds 10 passes: the 6 runtime and copy tests and the 4 `--trace-enter` tests.

New tests (all pass in the set run; the 6 header-gated ones skip in the unset run):
- `runtime: the first miss per target logs its target and caller, later misses count, and the summary follows`
- `runtime: more targets than the table holds are counted in an overflow line, not printed`
- `runtime: PE_RECOMP_STRICT_UNRESOLVED exits 3 at the first miss, after its line`
- `runtime: pe_recomp_trap logs its VA and reason and exits 4`
- `runtime: pe_recomp_rt.c compiles with zig cc -std=c11 -Wall -Werror against the pinned header`
- `whole: the output folder carries runtime/pe_recomp_rt.c with the same bytes as the repository file` (ungated)
- `whole: without --trace-enter the unit is byte-identical to the plan 05 output` (ungated)
- `whole: --trace-enter calls recomp_trace_enter once per entry, after g_cur_func and the flag read-in, and declares it once` (ungated)
- `trace: the trace call follows the g_cur_func store and the flag read-in in the order RECOMP_ENTER gives` (gated)
- `lift: --trace-enter needs --all` (ungated)

## Verification

| Check | Result |
|---|---|
| `zig build test --summary all` unset / set | exit 0 both; counts above |
| Golden hash, no flag (SHA-256 of `units/unit_0000.ll` of the two-function fixture) | `37de9b54…6a6f`, 14135 bytes, equal to the HEAD value taken before any change |
| thotd image, `lift --all` with the HEAD binary and with the new binary (no flag), `diff -r` | identical except the new `pe_recomp_rt.c`; manifest, units, dispatch, funcs and `refusals.txt` identical (3261 functions, 9 units, 1887 traps) |
| thotd image, `lift --all --trace-enter` | rc 0; 3261 `recomp_trace_enter` calls for 3261 defines; `declare` once in each of the 9 units |
| `zig cc -c -O0 -w` on each of the 9 trace units | 9 of 9 rc 0 |
| `zig cc -c -std=c11 -Wall -Werror -I<recomp32>` on the copied `pe_recomp_rt.c` in the output | rc 0; the copy equals `runtime/pe_recomp_rt.c` (`cmp`) |
| `grep -c 'PE_RECOMP_STRICT_UNRESOLVED' runtime/pe_recomp_rt.c` | 2 (plan: at least 1) |
| `grep -c 'trace_enter' src/lift/whole.zig` | **0** (plan: at least 1). See Deviations, item 5 |

The "Zydis fails but Capstone decodes" and "failed command" lines in the logs are the existing oracle diagnostics that earlier plans recorded. They are not failures.

## Deviations from Plan

**1. `build.zig` changed (not in the plan's `files_modified`).** `@embedFile` cannot reach `runtime/` from `src/`. Verified with a scratch test on Zig 0.17.1: `embed of file outside package path: '../../runtime/rt.c'`. The fix is a `WriteFiles` folder holding a copy of the runtime and a one-line wrapper, which is imported as an anonymous module. The bytes embedded are the file's own.

**2. `flags.zig` changed (not in the plan's `files_modified`).** The entry branch that carries the trace block lives in `flags.emitEntryUnpack`, so the option is threaded there. The plan said to emit the call after `g_cur_func` is set. The block is placed after the kind check, which is where the flags have been read in.

**3. The trace block is separate from the start block.** Plan 06-06 said the call goes "after g_cur_func is set". It does, but it sits in its own block, not in the start block. A loop back edge to the start block would otherwise run the hook on every iteration, not once per entry.

**4. `src/main.zig` usage line** also lists `[--trace-enter]`. This was not in the plan's list; it keeps the top-level usage consistent with the `lift` usage.

**5. `grep -c trace_enter src/lift/whole.zig` is 0.** The plan expected the option in `whole.zig`. The option is threaded through `lift.zig` (the flag, the whole-mode caller, the `Mode` field), `emit.zig` (`Options.trace_enter`), `flags.zig` and `profile_recomp32.zig` (the IR). `whole.zig` only lays out files and formats C and the manifest, so it has no IR to change. The plan's artifact line is not met as worded.

**6. Overflow does not count distinct targets.** The plan said a target that does not fit is "counted as distinct overflow". Counting distinct targets beyond the table needs unbounded memory. The implementation counts the misses on those targets in one overflow line. The summary says that it does not count per target.

**7. The runtime is not linked into the corpus host (`test/lift/whole_host.c` unchanged).** `whole_host.c` already defines `pe_recomp_unresolved` and `pe_recomp_trap`. Its stdout lines are the corpus's expected output (`trap 0x… reason`, `unresolved 0x…`), so swapping it would change those tests. The runtime's behaviour is covered by its own driver (`test/lift/rt_driver.c`, a new file). An end-to-end check, a generated unit that misses and logs through the runtime, is not run by any automated test. Plan 06-08 will exercise it in the game build.

**8. Header-gated tests.** The runtime includes `recomp_types.h`, as the plan says, so the driver tests and the compile check need `PE_RECOMP_RECOMP32_DIR`. The plan did not say so for Tests 1 to 3. They skip with a message when the variable is unset.

**9. The "two runs, one per flag" comparison** (plan Test 2) was not written as a two-run comparison. The stored-hash test checks the flag-off output against the HEAD golden value, and the thotd tree diff checks the same thing on the real image. Flag-on output is checked by the placement tests, not by a diff against flag-off output.

**10. `emitModuleWhole` gained a parameter** (`trace_enter: bool`, after `wrapped`). Its three callers were updated (`liftAll` and two corpus tests, with `false`). `emitModule` (function mode) is unchanged.

### Known limits (not defects against the plan)

- No link of the trace-mode output with a RECOMP_TRACE host (`calltrace.c` defines `recomp_trace_enter`). Compile checks only.
- The runtime's miss path has no end-to-end test through generated units (item 7).
- `.planning/ROADMAP.md` was already modified before this plan, and `.planning/state.json` is untracked. Neither was staged or committed. STATE.md and ROADMAP.md were not updated by this plan.
- `thotd-recomp/build.zig` shows as modified in its own tree. Its mtime is 15 Dec, before this plan, and this plan did not write to that tree.

## Threat Flags

None. The runtime writes only VAs and fixed reason strings to stderr (T-06-14 holds). The output copy comes from the embedded bytes, not from a path read at run time (T-06-13, checked by the byte-equality test). The miss table is fixed at 4096 slots, with an overflow count (T-06-12).

## Self-Check

- [x] `runtime/pe_recomp_rt.c` and `test/lift/rt_driver.c` exist; commits 1281594 and ad5c1e2 exist on `gsd/phase-4-integer-flag-and-control-flow-lifting`.
- [x] Full suite green with a fresh cache, with and without `PE_RECOMP_RECOMP32_DIR`.
- [x] Output without `--trace-enter` is byte-identical to the HEAD output (golden hash and thotd tree).
- [x] `/home/galib/recomp-builds/thotd-recomp` not written to by this plan.
- [x] No game bytes committed; the thotd outputs were scratch and are removed at the end of the run.
- [x] `.planning/state.json` and `.planning/ROADMAP.md` not staged or committed.

## Self-Check: PASSED
