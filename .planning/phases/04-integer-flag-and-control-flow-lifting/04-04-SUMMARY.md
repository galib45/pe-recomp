---
phase: 04-integer-flag-and-control-flow-lifting
plan: 04
subsystem: lift
tags: [lift, recomp32, llvm-ir, cfg, control-flow, tail-call, musttail, analyze, native-oracle, corpus]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "tracer, recomp32 profile, native i386 oracle and corpus runner (plan 01); build-time rebase and manifest (plan 02); eager i1 flags, ALU, moves and stack (plan 03)"
  - phase: 03-function-discovery
    provides: "discover.discover function starts and the analysis that lift now consumes"
provides:
  - "src/analyze/inputs.zig: shared construction of discover.Inputs from a layout; analyze uses it and its output is unchanged"
  - "src/lift/cfg.zig: per-function recursive-descent CFG with incoming-edge leaders, tail blocks for other function starts, a 65536-instruction bound, and refusals for jumps outside the code section and for indirect jumps"
  - "src/lift/emit.zig: block emission in ascending VA with explicit terminators (br, br i1, exit contract, tail call)"
  - "jcc (16 forms), jecxz, loop, loope, loopne, ret and ret imm16, and a named call refusal (plan 05)"
  - "lift --function accepts only a function start that analyze reports on the rebased copy"
  - "corpus: 73 cases (control flow added), 19272 vectors agree with the native oracle"
affects: [04-05 (calls, indirect and table-form jumps, back-edge yield use the same CFG and tail path), 04-06..04-09, Phase 6 (whole-program lift reuses the CFG and tail emission)]

# Actuals (chars/4 over the realized diff, 8cb6506..629aa89)
actuals:
  tokens: 26000
  tasks: 3
  commits: 2

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Leaders from incoming-edge counts: a VA is a leader unless it has exactly one incoming edge and that edge is a plain fall-through; overlapping decodes split correctly"
    - "A branch to another function start is a tail block (publish, musttail, ret void) labelled b_<start>; the caller branches to it, so jumps, conditional branches and fall-throughs share one path"
    - "Refusals name the VA and the reason; the module is discarded, so a refused lift writes no file"
    - "Config VA lists are shifted by the rebase delta before analysis, so lift sees the same clue sources analyze would"

key-files:
  created:
    - src/analyze/inputs.zig
    - src/lift/cfg.zig
    - src/lift/emit.zig
  modified:
    - src/analyze.zig
    - src/lift.zig
    - src/lift/x86.zig
    - src/lift/profile_recomp32.zig
    - src/lift/corpus.zig
    - src/main.zig
    - test/lift/oracle32.c

key-decisions:
  - "Leaders are computed from incoming edges after decoding, not from the walk: a VA reached by two edges, or by a branch, starts a block. This makes overlapping instruction streams split correctly."
  - "Conditional branches into a function start become tail blocks too (one rule for jmp, jcc and fall-through). The plan did not state this case."
  - "ret imm16 is lowered in x86.lowerRet (esp += 4 + imm16), not in emitExit. emitExit still publishes and returns; the esp adjustment lives with the instruction."
  - "Loop-family counters are not guarded in the emitted IR: the loop counts ecx down exactly as the CPU does. The corpus guards the count (OR with 1), so each case runs at most 7 iterations."
  - "Config VA lists (entry points, seeds, skip ranges) are shifted by the rebase delta in lift. The config names VAs in the input's coordinates."

patterns-established:
  - "Each control-flow corpus case is a self-contained function whose jumps name other case indices through comptime displacements (jmpRel32), so the oracle maps them the same way"
  - "The corpus runner asserts the ret 8 esp delta is exactly 8 on every vector, in addition to the harness-versus-oracle comparison"

requirements-completed: [LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "lift --function accepts only an analyze function start on the rebased copy; any other VA exits 1 with 'not a function start found by analyze'"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "CLI run: lift thotd.exe --function 0x00401005 -> 'lift: 0x00401005: not a function start found by analyze', exit 1"
        status: pass
    human_judgment: false
  - id: D2
    description: "The per-function CFG is built by recursive descent; a branch into another function start is a tail; a target outside the code section exits 1"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/cfg.zig: cfg diamond, cfg loop, cfg tail jmp, cfg fall-through tail, cfg refuses a jump outside the code section, cfg bound, cfg refuses an indirect jump"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: 73 cases, 19272 vectors, harness and native oracle agree"
        status: pass
    human_judgment: false
  - id: D3
    description: "Conditional jumps lower to br i1 on the flags predicates; the 16 jcc forms and loop, loope, loopne and jecxz match the native oracle"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: cases jo .. jg (16), loope_body, loopne_body, loop_insn_jecxz, jecxz_skip_inc, loop_sum_jz_jnz, diamond_cmp_jg"
        status: pass
      - kind: unit
        ref: "src/lift/x86.zig: branch mnemonics: jcc maps to its condition code, jmp and call are not conditional, the loop family is"
        status: pass
    human_judgment: false
  - id: D4
    description: "A tail call publishes registers and flags, emits musttail call void @sub_<target>() then ret void, and matches the oracle"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: tail_jmp_add11 (explicit jmp) and fall_tail_inc16 (fall-through) match the oracle"
        status: pass
      - kind: unit
        ref: "src/lift/emit.zig: emit a jmp to a leader writes an explicit br, and the tail block publishes and musttails"
        status: pass
    human_judgment: false
  - id: D5
    description: "ret and ret imm16 pop the return address (esp += 4 + imm16) before publishing; esp delta is 8 for ret 8"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: ret_imm16_8 matches the oracle, and the runner asserts espDelta == 8 on every vector"
        status: pass
    human_judgment: false
  - id: D6
    description: "analyze output is byte-identical before and after the Inputs refactor"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "analyze thotd.exe: 52639 lines before and after, cmp reports no difference; env-gated analyze pins pass (oracle binary 57 passed, 1 skipped with -Dgame)"
        status: pass
    human_judgment: false
  - id: D7
    description: "The lifted output compiles with zig cc -c -O2 for real thotd functions with branches"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "CLI on thotd: 0x00412224 (4 blocks) and 0x00415e6c (3 blocks) lift with exit 0 and zig cc -c -O2 -Wno-override-module exits 0"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 2
plan_head_before: 8cb6506160ed5708dd0d3a6791e0c9144bf128f2
plan_head_after: 629aa89fda3c36305b734f429fcc6ddecc39c245
status: complete
---

# Phase 4 Plan 04: Per-function CFG, jumps, tail calls, ret imm16 and the loop family

**`lift --function <start>` lifts a whole function with branches to IR blocks: jcc, jecxz, loop, loope, loopne, jmp, ret and ret imm16, and tail calls to other function starts. 73 corpus cases agree with the native i386 CPU on 19,272 fixed-seed vectors, and real thotd functions with branches compile with `zig cc -c -O2`.**

## Performance

- **Tasks:** 3 of 3 complete
- **Commits:** 2 production commits: `a39d6ef` (tasks 1 to 3) and `629aa89` (16-bit `ret` refusal, found in review); see Deviations for why the three tasks share one commit
- **Duration:** not measured

## Accomplishments

- `src/analyze/inputs.zig` holds the shared construction of `discover.Inputs` (code section, IAT range, HIGHLOW sites). `analyze` calls it; its output on thotd is byte-identical to the output before the refactor (52,639 lines, `cmp` no difference).
- `src/lift/cfg.zig` builds the per-function graph by recursive descent over the file-backed code section. Leaders come from incoming-edge counts computed after decoding. A VA is a leader unless it has exactly one incoming edge and that edge is a plain fall-through, so overlapping instruction streams split correctly. Blocks are sorted by start VA, and every decision is by VA, so the output does not depend on hash-map order.
- Branch targets and fall-throughs that reach another function start become tail blocks. A jump outside the code section, an indirect jump, an undecodable instruction, a branch into a config skip range, and a function over the instruction bound are each refused with the VA and reason.
- `src/lift/emit.zig` emits every block with an explicit terminator: `br label` for a jump or fall-through, `br i1` for a conditional branch, the exit contract for `ret`, and the tail-call form for a tail block.
- `src/lift/x86.zig` gains the 16 jcc forms (by condition code), jecxz, loop, loope, loopne, and `ret imm16`. A call instruction is refused by name: `unsupported call (Phase 4 plan 05)`.
- `src/lift.zig`: `--function` must be a function start that `analyze` reports on the rebased copy. Otherwise the lift exits 1 with `not a function start found by analyze`. Config VA lists are shifted by the rebase delta before analysis.
- `src/lift/corpus.zig` grows from 47 to 73 cases. The new cases cover a diamond, two loop forms, jecxz, `ret 8`, an explicit tail jump, a fall-through tail, and one case per jcc condition code plus loope and loopne.

## Task Commits

Each task was implemented in order and verified with `zig build test` after each step. The three tasks share `src/lift.zig` (the `emitModule` signature changed for task 1 and task 2 together) and `src/lift/corpus.zig` (the call sites and the new cases), so they landed in one commit:

1. **Task 1: shared analysis inputs and the per-function CFG** - part of `a39d6ef`
2. **Task 2: control-flow emission, jcc, jmp, ret, ret imm16, tail calls and the loop family** - part of `a39d6ef`
3. **Task 3: control-flow corpus cases matched against the native oracle** - part of `a39d6ef`

## Measured results

- **Bound:** `cfg.max_instructions` = 65536 reachable instructions per function. Of the 40 thotd functions tried by the CLI (the small ones from the analyze output), none returned TooLarge. The bound was not measured across all functions.
- **Fall-through tail count:** 1 in the corpus (`fall_tail_inc16`). Not measured on thotd: the CLI does not print the count, and the thotd functions tried had no tail call.
- **analyze byte identity:** captured the `analyze` output of `thotd.exe` before any change (52,639 lines) into the scratchpad, then compared after the refactor and again on the final binary: identical.

## Corpus and oracle

- **Cases:** 73, **vectors:** 73 x 264 = 19,272. The runner prints `lift corpus: 73 cases, 19272 vectors, harness and native oracle agree`.
- **Mask choices:** loop, jecxz and jcc cases that end on a logic instruction use `mask_logic` (0x8C5), because `test` and `and` leave AF undefined and the jz path ends with `test`. This is the defined-flag set the plan's 0x8D5 would have compared incorrectly. Every other case uses `mask_arith`.
- **Loop bounds:** `loop_sum_jz_jnz` masks the counter to 0..63 and guards the first iteration. `loope_body` and `loopne_body` OR the counter with 1 (count 1..7). No case can run 2^32 iterations.
- **Oracle fix:** `test/lift/oracle32.c` now restores `esp` to its value before the call after recording `guest_esp_after`. Without it, `ret 8` (a callee that pops its arguments) left the oracle's saved registers in shifted slots and the oracle process crashed, so no comparison ran. For balanced callees the restore is a no-op.
- **Mutation check:** swapping the taken and fall-through labels of `br i1` makes the corpus fail with `MISMATCH case diamond_cmp_jg vector 0`, harness `0 0 2 0 0 0 0 0 68`, oracle `0 0 1 0 0 0 0 0 68`. The file was restored and `cmp` confirmed it.

## Real thotd functions (CLI, not part of the test run)

- `0x00411930`: lifts, one block, `zig cc -c -O2` exit 0.
- `0x00412224` (4 blocks) and `0x00415e6c` (3 blocks): lift with conditional branches, `zig cc -c -O2` exit 0.
- Refused, as expected by the plan: `0x0047694C` and `0x00426E68` (the plan's SC2 functions) need `imul` and `shl`, which are outside this plan. Many small functions need `call` (plan 05), `shl`, `shr`, `sar`, or segment-override handling.

## Decisions Made

- **Tail blocks for every function-start target.** A jump, a conditional branch, and a fall-through that reach another function start all branch to a tail block at that start (`b_<start>:`, publish, `musttail`, `ret void`). The plan defined the jump and fall-through cases; the conditional case follows the same rule.
- **Fall-through into a start is a `br` to the tail block**, not an inline tail. The behaviour is identical; the IR is one block longer.
- **`ret imm16` lives in `x86.lowerRet`.** The plan's action said `emitExit` adjusts esp; the adjustment is an instruction effect, so it stays with the instruction and `emitExit` still publishes and returns.
- **Config lists shift by the rebase delta** in `lift`. The alternative (passing no config to lift's analysis) would let a function reachable only through a config seed be refused, and would decode config skip ranges as code.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] Oracle crashed on `ret 8`**
- **Found during:** Task 3 (first corpus run)
- **Issue:** The oracle returned from a callee that pops 8 extra bytes, and its saved-register restore read the wrong slots; the process crashed before writing any result, so the corpus stopped with `oracle failed`.
- **Fix:** `test/lift/oracle32.c` restores `esp` to `guest_esp_before` after recording `guest_esp_after`.
- **Files modified:** `test/lift/oracle32.c`
- **Commit:** `a39d6ef`

**2. [Rule 2 - Missing critical coverage] Corpus did not cover all 16 jcc forms or loope and loopne**
- **Found during:** Task 3, checking the must-haves against the corpus
- **Issue:** The plan's task list named jg, the loop, jecxz, and jz/jnz only. The must-haves name every jcc form and loope/loopne.
- **Fix:** Added 18 cases: one per condition code, `loope_body`, `loopne_body`.
- **Files modified:** `src/lift/corpus.zig`
- **Commit:** `a39d6ef`

### Plan-scope and wording notes

- **Mask for loop cases:** plan said 0x8D5; the cases use 0x8C5 (`mask_logic`), because the `test` on the jz path leaves AF undefined. The plan's mask would compare an undefined bit.
- **Acceptance grep `musttail call void` in `emit.zig`:** the plan's action text places `emitTail` in `profile_recomp32.zig`, so the `musttail` text is there, not in `emit.zig`. `emit.zig` calls `profile.emitTail`.
- **Commit granularity:** the three tasks were not committed separately (see Task Commits above). The 16-bit `ret` refusal is its own commit.
- **Analysis start check:** the message prints the VA the user typed (input coordinates). The lowering and CFG messages print the emitted VA (open item 1 from plan 02, unchanged).

## Issues Encountered

- The first `analyze` comparison printed IDENTICAL from a stale binary, because the build had failed (a `relocs.reason` call on a wider error set). The build was fixed, the binary removed and rebuilt, and the comparison rerun: identical. Later changes did not touch `analyze`; the final binary was compared again.
- `zig build test` prints nothing when the test step is cached; quoted results use fresh `--cache-dir` runs and the test binaries run directly.

## Open Issues (not fixed here)

1. **Diagnostics use the emitted VA** (plan 02 open item 1). Unchanged; the new start-check message is the exception.
2. **`declare void @sub_<VA>()` for external tail targets** is emitted by the CLI path but no test covers it (the corpus defines every tail target in its module). No thotd function tried had a tail call.
3. **Calls, indirect jumps and table-form switches** are refused by name (plan 05). The back-edge yield is plan 05.
4. **`relocs.walkBlocks` OutOfMemory for a non-file-backed reloc directory** (plan 02 open item 2). Unchanged; outside this plan's files.
5. **16-bit `ret` (`66 C2`, `66 C3`)** is refused by name in `lowerRet` (commit `629aa89`). No test covers that refusal; it was checked by reading the code only.

## Threat Flags

None beyond the plan's threat model. The CFG reads only the file-backed code section (T-04-10), and the instruction bound is enforced before each decode (T-04-11). `TooLarge`, `JumpOutside` and the skip-range refusal each stop the lift before any file is written.

## Known Stubs

None.

## Self-Check: PASSED

- Created files exist: `src/analyze/inputs.zig`, `src/lift/cfg.zig`, `src/lift/emit.zig` (checked with `[ -f ]`).
- Production commits are ancestors of HEAD: `a39d6ef` and `629aa89` (checked with `git rev-list --count 8cb6506..HEAD` = 2).
- Final suite on fresh caches: ungated `zig build test` exit 0 (unit 264 passed, 8 skipped; oracle 55 passed, 3 skipped; corpus 73 cases, 19272 vectors agree); gated `zig build test -Dgame=...` exit 0 (unit 272 passed; oracle 57 passed, 1 skipped).
