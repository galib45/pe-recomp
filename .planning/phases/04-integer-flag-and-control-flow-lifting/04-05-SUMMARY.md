---
phase: 04-integer-flag-and-control-flow-lifting
plan: 05
subsystem: lift
tags: [lift, recomp32, llvm-ir, call, indirect-call, jump-table, switch, back-edge, yield, g_cur_func, corpus, native-oracle]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "recomp32 profile, flags, CFG and tail emission (plans 01-04); native i386 oracle and corpus runner"
  - phase: 03-function-discovery
    provides: "discover.Site (table, entries, resolved) and the HIGHLOW-run jump-table detection (D-05)"
provides:
  - "src/lift/profile_recomp32.zig: emitCall, emitIndirectCall, emitIndirectTail, emitSwitch, emitUnresolved, emitBackEdge; entry sets g_cur_func"
  - "src/lift/x86.zig: direct and indirect call lowering, table-form switch lowering (lowerSwitch), indirect jump target"
  - "src/lift/cfg.zig: resolved switches from analysis (entries read from the code bytes), indirect jumps as terminators, direct calls must name a function start"
  - "src/lift/emit.zig: back edges count and yield, indirect and switch terminators, direct callees declared once per module"
  - "src/lift.zig: switchesFrom(analysis.sites); emitModule takes the resolved switches"
  - "test/lift/harness.c: recomp_lookup, pe_recomp_unresolved (exit 3), yield hook counter, cur_func and yields report on stderr"
  - "corpus: 80 cases (5 call/switch/loop cases in plan 05 task 2, 2 callee-saved cases in task 3); unresolved-target test"
affects: [04-06..04-09, Phase 6 (whole-program dispatch: recomp_lookup and pe_recomp_unresolved are the interop points it must confirm)]

# Actuals (chars/4 over the realized diff 74821c6..caa1a20)
actuals:
  tokens: 15059
  tasks: 3
  commits: 3

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "A direct call pushes RECOMP_RETADDR at the new esp, publishes registers and flags, calls sub_<callee>, then reloads registers and flags from the globals and restores g_cur_func"
    - "An indirect transfer computes its target first, resolves it with recomp_lookup, and a null answer goes to pe_recomp_unresolved (unreachable); no path jumps to an unresolved address"
    - "A table-form jmp reads its target dword from guest memory at run time and switches over the analysis entries that are in the code or are function starts; anything else falls to the unresolved report"
    - "A backward branch counts g_backedges on the taken path only; with a hook set, every 0x10000th one resets the count and calls the hook with registers published around it"

key-files:
  created: []
  modified:
    - src/lift/profile_recomp32.zig
    - src/lift/x86.zig
    - src/lift/emit.zig
    - src/lift/cfg.zig
    - src/lift.zig
    - src/lift/corpus.zig
    - test/lift/harness.c

key-decisions:
  - "Header names used, all from recomp_types.h: RECOMP_RETADDR (0xDEAD0000) as the dummy return address; RECOMP_CALL's order (push, FLAGS_OUT, REGS_OUT, call, REGS_IN, g_cur_func restore); recomp_lookup for the dispatch lookup; recomp_yield_hook and g_backedges for the back edge; RECOMP_YIELD_EVERY = 0x10000."
  - "Interop addition: pe_recomp_unresolved(uint32_t) is not in recomp_types.h. The header's RECOMP_ICALL prints `ICALL: unresolved` and carries on; recomp32 lowering must stop, so this plan declares the name in profile_recomp32.zig and the harness defines it (print `unresolved 0x<VA8>`, exit 3). Phase 6 must confirm the name or pick the host's own."
  - "The back edge follows RECOMP_BACKEDGE exactly: the count resets only when the hook fires (hook set and count reached 0x10000). The plan's 'low 16 bits are zero' test was not used."
  - "The switch lowering lives in profile_recomp32.zig (emitSwitch, called from x86.lowerSwitch), the same split as calls and indirects. The emitted IR text `switch i32` is therefore not in x86.zig."
  - "A switch entry that is neither inside the code section nor a function start is left out of the switch, so a jump to it reports unresolved. The plan's 'indirect path' for such an entry would miss in the dispatch table too (only starts are dispatched, and an import bridge is outside the code section). Recorded as a deviation."
  - "Table size is 4 entries, not the plan's 3. `and eax, 3` reads four indexes; with 3 entries the fourth read goes past the table."
  - "A tail jump does not restore g_cur_func (RECOMP_ITAIL does not). The runner expects the tail target's VA for the two tail cases (tail_jmp_add11, fall_tail_inc16) and the case's own VA for every other case. The plan's 'equals the outer case's VA for every case' does not hold for tail cases."
  - "The corpus seeds the analysis with every case VA. Analysis walks from the entry point only, so the switch site in case 76 is not decoded otherwise and no Site is recorded."
  - "Callee-saved case: callee_clobber uses xor (2 bytes each) to clear ebx, esi, edi and ebp, so it fits the 16-byte slot; mov imm32 would need 20 bytes."
  - "Direct calls: cfg refuses a call whose target is not a function start known to analysis (named `direct call to a non-function-start`). A call to an import thunk therefore refuses, as the plan requires."

patterns-established:
  - "Every lifted call, indirect call and indirect tail publishes registers and flags before the transfer, and each callee publishes at its ret, so the corpus invariant is: publishes == ret voids + direct calls + indirect calls (back-edge hook excluded)"
  - "A corpus case whose behaviour needs a clean counter (the loop) runs in its own harness invocation; its yield count is checked against floor(back_edges * vectors / 0x10000)"

requirements-completed: [LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "A direct call to a function start stores the return address, publishes state, calls sub_<callee>, reloads registers and flags, and restores g_cur_func"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: call_direct_add11 agrees with the native oracle on 264 vectors; g_cur_func check passes"
        status: pass
      - kind: unit
        ref: "src/lift/profile_recomp32.zig: call pushes the dummy return address, publishes, calls the callee and restores g_cur_func"
        status: pass
    human_judgment: false
  - id: D2
    description: "An indirect call through a register or a memory dword resolves through recomp_lookup and calls through the pointer"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: call_indirect_reg and call_indirect_mem agree with the native oracle"
        status: pass
    human_judgment: false
  - id: D3
    description: "A table-form jmp reads its target from memory at run time and switches over the analysis entries; the analysis resolves the fixture switch site"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: switch_and3 agrees with the oracle; siteResolved check at 0x004014C3 passes"
        status: pass
      - kind: unit
        ref: "src/lift/cfg.zig: cfg table switch (in-code entries are leaders, a start is a tail, an outside entry is left out); src/lift/profile_recomp32.zig: switch emits one case per target and the unresolved default"
        status: pass
    human_judgment: false
  - id: D4
    description: "Every backward branch counts g_backedges and yields on each 0x10000th back edge"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: loop_backedge_yield agrees with the oracle; separate run reports yields=281 over 18479736 back edges, equal to floor(69999*264/65536)"
        status: pass
      - kind: unit
        ref: "src/lift/emit.zig: a backward jmp counts a back edge before its br"
        status: pass
    human_judgment: false
  - id: D5
    description: "An unresolved indirect target stops the run with exit 3 and prints the VA"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: an indirect call to a non-dispatch VA is reported by name and exits 3 (passes: exit 3, stdout `unresolved 0x00402010`)"
        status: pass
    human_judgment: false
  - id: D6
    description: "g_cur_func is set at entry and restored after every guest call; the callee-saved registers agree with the native CPU across a call"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: callee_clobber and push_call_pop_regs agree with the oracle; the cur_func line after every vector equals the case's VA (tail cases: the tail target's VA)"
        status: pass
      - kind: unit
        ref: "src/lift/profile_recomp32.zig: entry sets g_cur_func to the function VA before any register is read"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 3
plan_head_before: 74821c6
plan_head_after: caa1a20
status: complete
---

# Phase 4 Plan 05: Calls, indirect transfers, table switch and back-edge yield

**Direct and indirect calls, table-form switches, and back-edge yields lift to recomp32 IR that follows `recomp_types.h`: registers and flags cross every transfer, `g_cur_func` is restored, and an unknown indirect target stops the run with exit 3. The corpus is 80 cases and 21,120 vectors, all agreeing with the native i386 CPU.**

## Performance

- **Tasks:** 3 of 3 complete
- **Commits:** 3 (`8a9dc68`, `c3ecd64`, `caa1a20`)
- **Duration:** not measured

## Accomplishments

- Direct `call rel32` to a function start: dummy return address at the new esp, register and flag publication, `call void @sub_<callee>()`, reload of registers and flags, `g_cur_func` restored.
- Indirect `call r/m32`: the target is read before esp moves, resolved with `recomp_lookup`, a null answer goes to `pe_recomp_unresolved` (unreachable), otherwise called through the pointer.
- Indirect `jmp` without a table: publish, resolve, `musttail` through the pointer, `ret void`.
- Table-form `jmp [table + idx*4]` with a resolved analysis site: the target dword is read from guest memory, then `switch i32` over the table's in-code entries and function starts; the default is the unresolved report.
- Every backward branch (jmp, and the taken edge of jcc and loop forms) counts `g_backedges` and yields on the 0x10000th.
- The entry block sets `g_cur_func` to the function's VA before any register is read.
- `lift --function` and the corpus both take resolved switches from analysis (`lift.switchesFrom`).

## Header names used (recomp_types.h)

| Use | Name in the header | Where used |
|-----|--------------------|-----------|
| dummy return address | `RECOMP_RETADDR` (0xDEAD0000) | `emitPushRetAddr` |
| call sequence | `RECOMP_CALL_P`: push, FLAGS_OUT, REGS_OUT, call, REGS_IN, `g_cur_func` restore | `emitCall`, `emitIndirectCall` |
| dispatch lookup | `recomp_lookup(uint32_t)` | `emitLookup` (harness defines it over the dispatch table) |
| indirect tail | `RECOMP_ITAIL` (no `g_cur_func` restore) | `emitIndirectTail` |
| yield hook | `recomp_yield_hook` | `emitBackEdge` (harness counts yields) |
| back-edge counter | `g_backedges` | `emitBackEdge` |
| yield interval | `RECOMP_YIELD_EVERY` = 0x10000 | `yield_every` |
| current function | `g_cur_func` | entry, after every call |

**Interop addition (for Phase 6 to confirm):** `pe_recomp_unresolved(uint32_t)` is not in `recomp_types.h`. Its `RECOMP_ICALL` reports `ICALL: unresolved` and continues with `eax = 0`, which a lifted function cannot do. The harness defines the name; it prints `unresolved 0x<VA8>` on stdout and exits 3.

## Switch fixture status

On the fixture, the analysis resolves the switch site at `0x004014C3` (`switch_and3`, the `jmp` three bytes into the case). The corpus checks this before the lift and fails with `analysis does not resolve the switch` if not. The table is four code addresses in `.text`, found through a HIGHLOW block (D-05); the analysis needs its cases seeded, see Deviations.

## Corpus and verification

Final run, fresh cache (`zig build test --summary all --cache-dir /tmp/claude-1000/cache-final`), exit 0:

```
lift corpus: zig 0.17.1
lift corpus: 80 cases, 21120 vectors, harness and native oracle agree
lift corpus: back-edge yield 281 over 18479736 back edges
Build Summary: 5/5 steps succeeded; 326/337 tests passed (11 skipped)
test success
+- run test 271 pass, 8 skip (279 total)
+- run test 55 pass, 3 skip (58 total)
```

- The `failed command: .../test --listen=-` line is the build runner's listen-mode note; the step result is success (exit 0).
- The `Divergence at VA 0x00401000` line in the test stderr is printed on purpose by `oracle: unnamed divergence fails and reports address and both results`.
- The baseline before this plan: 264 passed, 8 skipped, exit 0; the corpus had 73 cases and 19,272 vectors.
- Unresolved-target test: exit 3, stdout contains `unresolved 0x00402010`.
- Back-edge yield: the loop case runs alone in its own harness run (`yields` starts at zero); 281 = floor(69999 × 264 / 65536), matching the count the plan states.
- Publish invariant updated: each `ret void` and each guest call publishes state (`publishes == rets + direct calls + indirect calls`, with the back-edge hook call excluded).

### Real thotd functions (CLI, not part of the test run)

- `0x00411930`, `0x00412224`, `0x00415e6c` (lifted in 04-04): still lift and compile with `zig cc -c -O2 -Wno-override-module`, exit 0.
- `0x0047694C` and `0x00426E68`: still refused, now for `imul` and `shl`, outside this plan.
- Sweep of 80 thotd functions (size 1..160 from `analyze`): 50 lift and compile with `zig cc -O2`; 30 refuse by name (see Sweep result below).

## Task Commits

1. **Task 1: call, indirect and table-switch lowering, back-edge yield, `g_cur_func`** — `8a9dc68`. Also carries the `cfg.zig` and `lift.zig` changes the lowering needs (not in the plan's file list), the corpus call-site change, and the harness link definitions.
2. **Task 2: harness dispatch, unresolved report, yield counter, `cur_func` report, five corpus cases, unresolved test** — `c3ecd64`.
3. **Task 3: callee-saved register cases and the `g_cur_func` assertion** — `caa1a20`.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Harness link definitions in Task 1** — the lifted module references `g_backedges`, `recomp_yield_hook`, `recomp_lookup` and `pe_recomp_unresolved`; the harness had none of them, so the existing corpus failed at link. Added the definitions with Task 1 (the yield hook was NULL until Task 2 installed the counter).

**2. [Rule 1 - Bug] Analysis did not decode the switch site** — the analysis walks from the entry point (case 0), so case 76 was never decoded and no `Site` was recorded. The corpus now seeds the analysis with every case VA (`inputs.fromLayout(..., .{ .seeds = &vas })`), as a config seed list would.

**3. [Rule 1 - Bug] Call displacement in `push_call_pop_regs`** — the call sits four bytes into the case, so its rel32 was computed from the case start and pointed at the wrong VA; analysis then (correctly) refused a call to a non-start. Fixed with `callRel32Va(site, target)`.

**4. [Rule 1 - Bug] `g_cur_func` expectation for tail cases** — `tail_jmp_add11` and `fall_tail_inc16` end in a tail to `add_11_ret`; `RECOMP_ITAIL` does not restore `g_cur_func`, so the expected value is the tail target's VA. The runner encodes this in `curFuncAfter`.

### Plan-scope and wording notes

- **Table size:** 4 entries, not 3, because `and eax, 3` indexes four slots.
- **Switch IR text location:** `emitSwitch` is in `profile_recomp32.zig`, not `x86.zig`; the acceptance grep `grep -c 'switch i32' src/lift/x86.zig` returns 0. The lowering entry point (`x86.lowerSwitch`) is in `x86.zig`.
- **Back-edge condition:** the header's `RECOMP_BACKEDGE` semantics (reset only when the hook fires), not the plan's "low 16 bits are zero".
- **Entries outside the code and not starts:** left out of the switch (a jump to them reports unresolved); the plan's "indirect path" would miss the same entries in the dispatch table.
- **Callee-saved case encoding:** `xor` to clear the four registers (the plan did not give bytes); `mov imm32` would need 20 bytes in a 16-byte slot.
- **Files beyond the plan's list:** `cfg.zig`, `lift.zig`, `corpus.zig` (all tasks) and `test/lift/harness.c` (the plan lists it, but Task 1 needed it too).
- **Commit granularity:** Task 1 lands the lowering in one commit with the link definitions; the plan's per-task split holds for tasks 2 and 3.
- **Host-callback entry** (a host calling a guest function and getting ebx, esi, edi, ebp back) is Phase 9 work and is not tested here.

## Issues Encountered

- The first Task 2 run failed the switch analysis check (see Deviation 2) and the publish invariant (calls now publish; the invariant now counts them). Both fixed as described.
- `zig build test` prints a `failed command: ... --listen=-` line on success; this is the build runner's listen-mode note, not a failure. The exit status is 0.

## Open Issues (not fixed here)

1. **Diagnostics use the emitted VA** (plan 02 open item 1). Unchanged.
2. **`relocs.walkBlocks` OutOfMemory for a non-file-backed reloc directory** (plan 02 open item 2). Unchanged; outside this plan's files.
3. **Non-8 flag kinds trap** (`llvm.trap` in `emitEntryUnpack`). Unchanged; Phase 6 adds kinds.
4. **Calls to import thunks are refused by name** (`direct call to a non-function-start`), because an import thunk is not in the analysis starts. Phase 6 (whole-program lift into thotd-recomp's host) decides how imports are bridged.
5. **Indirect transfers resolve only through `recomp_lookup`**; import bridges and `recomp_resolve`'s manual overrides are not consulted, and the header's `RECOMP_EH_MISS` and `RECOMP_TRAP` hooks are not lowered. Phase 6 and Phase 9.
6. **Switch entries outside the code section** are left out (Deviations); a host that dispatches them through import bridges would miss them.
7. **`pe_recomp_unresolved`** is an interop name (see Header names); Phase 6 must confirm it.

## Threat Flags

None beyond the plan's threat model. The switch reads its target dword through the memory handle with 32-bit address wrap (T-04-12); the default leads to the unresolved report (T-04-12); an unresolved indirect target stops with exit 3 (T-04-13); the return address is written at the new esp before the call and `g_cur_func` is restored (T-04-14).

## Known Stubs

None.

## Sweep result

80 thotd functions (size 1..160 from `analyze`, first 80 in VA order): **50 lift and all 50 compile with `zig cc -c -O2 -Wno-override-module`**; 30 refuse by name:
- 8 `call` with a `cs:` segment override (`unsupported call: segment override cs is not supported yet`): a segment-prefixed memory operand, refused by the existing prefix rule.
- 7 `sar`, 6 `shl`, 2 `shr`: shifts, outside this plan.
- 4 `fld`, 1 `fild`, 1 `daa`: x87 and BCD, Phase 5.
- 1 `scasb` with `rep`: string ops with a rep prefix, not lowered.

No refusal names a direct call to a non-start, so every call in the sample targeted a function start. The sweep is informational; the corpus is the proof.

## Self-Check: PASSED

- Commits exist: `git rev-list --count 74821c6..HEAD` = 3 (`8a9dc68`, `c3ecd64`, `caa1a20`).
- Files exist: `src/lift/profile_recomp32.zig`, `src/lift/x86.zig`, `src/lift/emit.zig`, `src/lift/cfg.zig`, `src/lift.zig`, `src/lift/corpus.zig`, `test/lift/harness.c`.
- Final suite on a fresh cache: `zig build test --summary all` exit 0, corpus 80 cases / 21,120 vectors agree, back-edge yield 281 matches the expected count.
