---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 02
subsystem: lift
tags: [recomp32, resolve, imports, dispatch-miss, zig, c-host]

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "lift --all, dispatch C, funcs header, whole_host.c (plan 01)"
provides:
  - "Indirect call, tail and switch targets resolve in recomp_resolve order: import check, manual, dispatch, import fallback"
  - "A dispatch miss logs the target, zeroes eax and continues (calls); tails and switch defaults publish, report and return"
  - "PE_RECOMP_HARNESS_CONTINUE makes the harness report return; the default still exits 3"
affects: [06-03 (trap lowering), 06-06 (runtime reports), 06-08 (thotd integration)]

actuals:
  tokens: 7211      # chars/4 over the realized diff (28,844 chars, b9cc212..HEAD)
  tasks: 2
  commits: 2

key-files:
  modified:
    - src/lift/profile_recomp32.zig
    - src/lift/corpus.zig
    - test/lift/harness.c
    - test/lift/whole_host.c
  not-modified:
    - src/lift/emit.zig   # the plan listed it; it has no unreachable and no lookup, so nothing changed there

key-decisions:
  - "Miss on a call: store 0 to the eax local and to @g_eax, then join without a reload. A reload would put stale globals back into the live registers (plan said to reload; this deviates, see below)"
  - "Switch default publishes before the report. lowerSwitch has no publication of its own, so the plan's 'publication already happened' does not hold for switches"
  - "The new interop cases are dedicated one-function fixtures, not rows in the 128-case table: the native oracle cannot run an import VA or a data call target"
  - "The import shim pops the dummy return address (g_esp += 4), as a 0-argument stdcall ret does, so esp is balanced"

patterns-established:
  - "Resolve chain is one function (emitResolve) that returns the answer and the miss label; each caller writes its own miss and join"
  - "Interop tests state their expected result in the test instead of comparing with the native oracle"

requirements-completed: [INT-01]

coverage:
  - id: D1
    description: "Indirect call resolves the import check first, then manual, dispatch, import fallback"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/profile_recomp32.zig#resolve: the import check comes first, then manual, dispatch and the import fallback"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig#interop: an import call reaches its host shim through the resolve chain"
        status: pass
  - id: D2
    description: "Miss on a call logs the target, zeroes eax, pushes nothing, joins without reload; no terminator after the report"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/profile_recomp32.zig#indirect call: a miss logs the target, zeroes eax, pushes nothing and joins without a reload"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig#interop: an unresolved indirect call logs its target and continues with eax zero"
        status: pass
  - id: D3
    description: "Tail miss publishes, reports and returns; switch default publishes, reports and returns"
    requirement: INT-01
    verification:
      - kind: unit
        ref: "src/lift/profile_recomp32.zig#indirect tail: publishes before the lookup, and a miss reports then returns"
        status: pass
      - kind: unit
        ref: "src/lift/profile_recomp32.zig#switch: one case per target, the default is the unresolved report"
        status: pass
  - id: D4
    description: "Default exit 3 kept; PE_RECOMP_HARNESS_CONTINUE returns from the report"
    requirement: INT-01
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#interop: an unresolved indirect call logs its target and continues with eax zero (stop mode: exit 3)"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig#lift corpus: an indirect call to a non-dispatch VA is reported by name and exits 3"
        status: pass

duration: n/a
completed: 2026-12-17
status: complete
---

# Phase 6 Plan 02: import resolve chain and dispatch-miss continuation Summary

**Indirect calls resolve in the `recomp_resolve` order (import check first, so IAT calls reach their shims), and a dispatch miss logs its target and continues with `eax = 0` as the header does. The Phase 4 exit-3 default is kept.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints.
- Commits: f8442ea (Task 1, resolve chain), d56fbde (Task 2, miss continuation).

## Accomplishments

- `emitLookup` is replaced by `emitResolve`, which emits `recomp_resolve` (recomp_types.h:1334-1349) in IR: `recomp_is_import` and `recomp_lookup_import` first, then `recomp_lookup_manual`, `recomp_lookup`, and `recomp_lookup_import` as the fallback. The answers join in one `phi`. A null final answer branches to the miss block.
- Indirect calls, tails and switches all go through the same chain. The dispatch-table order and the import check are unchanged in what they compare.
- A call miss logs the target through `pe_recomp_unresolved`, stores 0 to `%r_eax` and `@g_eax`, pushes nothing, and joins the hit path's continuation. No `unreachable` remains in the emitter.
- A tail miss and a switch default each publish (for a switch, this is new), report, and `ret void`.
- `harness.c` defines `recomp_is_import`, `recomp_lookup_manual` and `recomp_lookup_import`. `whole_host.c` defines the same three. `PE_RECOMP_HARNESS_CONTINUE` (set and non-empty) makes the harness report return; without it the harness exits 3.

## Extern set (Task 1)

The prelude now declares 21 names: the 18 from plan 04-09 and these three:

| Name (emitted) | Header line (recomp_types.h) | Declared as |
|---|---|---|
| `@recomp_is_import` | 1322 `RECOMP_WEAK int (*recomp_is_import)(uint32_t va)` | `@recomp_is_import = external global ptr` |
| `recomp_lookup_manual` | 1314 `recomp_func_t recomp_lookup_manual(uint32_t va);` | `declare ptr @recomp_lookup_manual(i32)` |
| `recomp_lookup_import` | 1315 `recomp_func_t recomp_lookup_import(uint32_t va);` | `declare ptr @recomp_lookup_import(i32)` |

The extern test in `corpus.zig` (`expected_externs`) lists all 21 in emitter order.

## Miss-path IR (Task 2)

For an indirect call through `%t5` (the emitted text, names as the emitter writes them):

```llvm
unres<U>:
  call void @pe_recomp_unresolved(i32 %t5)
  store i32 0, ptr %r_eax, align 4
  store i32 0, ptr @g_eax, align 4
  br label %cont<C>
go<G>:
  ; push RETADDR, store registers, publish flags, then
  call void %t<fn>()
  ; reload registers and flags, restore g_cur_func
  br label %cont<C>
cont<C>:
```

A tail miss ends `call void @pe_recomp_unresolved(i32 %t)` followed by `ret void`. A switch default publishes (`emitStoreRegs`, `emitPublish`), then reports and `ret void`.

## Verification

Commands run (scratch cache directories under the session scratchpad, not the repo):

| Run | Result |
|---|---|
| Baseline before any change: `zig build test --summary all` (fresh cache) | 360 passed, 12 skipped, 372 total; exit 0 |
| After Task 1 (`--cache-dir` scratch t1) | 362 passed, 12 skipped, 374 total; exit 0 |
| After Task 2 (cache-p02-t2, first run after the fix) | exit 0; the second test binary was cached, so the summary counts only the first binary |
| **Final, `PE_RECOMP_RECOMP32_DIR` unset** (fresh cache) | **365 passed, 12 skipped, 377 total; exit 0** |
| **Final, `PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32`** (fresh cache) | **366 passed, 11 skipped, 377 total; exit 0** |

The set run adds the header compile check (`interop_check.c compiled against ...`) and the whole-program link check (`whole-program fixture links; entry agrees with the native oracle on 264 vectors`). The unset run skips both, with the message `PE_RECOMP_RECOMP32_DIR not set`.

The new tests (five, all passing in both configurations):
- `resolve: the import check comes first, then manual, dispatch and the import fallback`
- `interop: an import call reaches its host shim through the resolve chain` (eax `0x11223344`, esp delta 0)
- `indirect call: a miss logs the target, zeroes eax, pushes nothing and joins without a reload`
- `indirect tail: publishes before the lookup, and a miss reports then returns`
- `interop: an unresolved indirect call logs its target and continues with eax zero` (stop mode: exit 3 with exactly `unresolved 0x00402010`; continue mode: exit 0, `5` in eax after the add, esp delta 0, and the instruction after the report is not a terminator)

Grep checks from the plan (run after Task 2):
- `grep -c recomp_is_import src/lift/profile_recomp32.zig` = 5 (expected >= 1)
- `grep -c recomp_lookup_import src/lift/profile_recomp32.zig` = 8 (expected >= 1)
- `grep -c unreachable src/lift/profile_recomp32.zig` = 0 (expected 0)

The "failed command: .../test" lines in the logs are the test runner echoing a test's stderr. They also appear in the baseline. The stderr is the existing Zydis/Capstone divergence diagnostic, not a failure.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] Switch default had no publication before the report**
- **Found during:** Task 2.
- **Issue:** The plan says the switch default publishes "already" before the transfer. `x86.lowerSwitch` emits the switch with no publication; the default went straight to the report.
- **Fix:** The default publishes (`emitStoreRegs`, `emitPublish`), then reports and `ret void`. This is one extra `ret` and one extra publish per switch, which the publish-count test accounts for.
- **Files modified:** `src/lift/profile_recomp32.zig`
- **Commit:** d56fbde

**2. [Rule 1 - Bug] The call-miss continuation must not reload registers**
- **Found during:** Task 2 (design).
- **Issue:** The plan says the miss branches to "the same post-call continuation", which reloads registers from globals. The reload would overwrite the live registers with stale globals, and the header's miss leaves them alone.
- **Fix:** The miss stores 0 to `%r_eax` (the local) and to `@g_eax`, then joins the call's continuation without a reload. The hit path keeps its reload.
- **Files modified:** `src/lift/profile_recomp32.zig`
- **Commit:** d56fbde

### Decisions taken where the plan left a choice

**3. Dedicated fixtures, not corpus-table rows.** The plan says to add corpus cases `call_import_shim` and `call_indirect_miss`. The 128-row table is compared with the native oracle on every row, and the oracle cannot run an import VA (`0x7F......` is not mapped) or call a data address. The two cases are one-function PE fixtures in `corpus.zig`, run through `harness.c`, with the expected results stated in the tests. This is the same approach plan 06-01 took for its fixture.

**4. Publish-count test.** The corpus test that counts publications against `ret void` now allows for an indirect tail's second `ret void` (its miss). The equation is `rets + direct + indirect == publishes + indirect_tails`.

**5. `emit.zig` unchanged.** The plan listed it under Task 2. It has no `unreachable` and no lookup, so nothing in it needed changing.

**6. Test child environment.** The continue-mode run sets `PE_RECOMP_HARNESS_CONTINUE` on the harness child process (the test replaces the child's environment). It is not set in a shell. The plan's verification line is covered by that test.

**7. Import shim pops the return address.** `import_stub` does `g_esp += 4`, as a 0-argument stdcall `ret` would. This is in the test harness only. The win32hle shims are game-side (plan 06-08 area), not changed here.

### Known limits (not defects against the plan)

- `unreachable` still appears in the module text, from `flags.zig:145`: the entry kind-guard ends in `llvm.trap` plus `unreachable`. That is a guard, not a call continuation. The no-terminator check looks at the instruction after each report call.
- Plan 06-03 owns the per-instruction trap ABI. `pe_recomp_trap` is still the plan 06-01 stub.
- The thotd-side `g_flag_k = 8` (plan 06-08) and the `pe_recomp_unresolved` definition in the runtime (plan 06-06) are not touched here.

## Known Stubs

None.

## Threat Flags

None. The change adds no new trust boundary; `recomp_is_import` and the import lookup are read from the pinned header's contract.

## Self-Check

- [x] `src/lift/profile_recomp32.zig`, `src/lift/corpus.zig`, `test/lift/harness.c`, `test/lift/whole_host.c` modified as described; commits f8442ea and d56fbde exist on `gsd/phase-4-integer-flag-and-control-flow-lifting`.
- [x] Full suite green with a fresh cache, with and without `PE_RECOMP_RECOMP32_DIR`.
- [x] `thotd-recomp` not modified; the header was read only.
- [x] `.planning/state.json` and `.planning/ROADMAP.md` not staged or committed by this plan (ROADMAP.md was already modified before this plan started and is left as it was).
- [x] No game bytes committed: the fixtures are the tests' own byte sequences.

## Self-Check: PASSED
