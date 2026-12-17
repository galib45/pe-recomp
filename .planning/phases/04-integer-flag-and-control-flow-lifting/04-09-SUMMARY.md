---
phase: 04-integer-flag-and-control-flow-lifting
plan: 09
subsystem: lift
tags: [lift, recomp32, interop, header-check, flag-cost, native-oracle, phase-close]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "plans 01 to 08: tracer, rebase, flags and ALU, CFG and tails, calls and switches, shifts and mul/div, refusals and strings, determinism and the thotd leaves"
provides:
  - "Extern-set test: the emitted recomp32 externs and host declares equal the 18-name list, in order"
  - "Header compile check: test/lift/interop_check.c compiled against thotd's recomp_types.h when PE_RECOMP_RECOMP32_DIR is set"
  - "test/lift/flag_cost.sh: scripted hot-loop flag measurement on the optimised assembly"
  - "Phase 4 close-out: success-criteria proof table, flag decision, interop names, refused forms, mask table, open items"
affects: [Phase 6 (confirms pe_recomp_unresolved and the other flag kinds, DF across the host boundary, import thunks), Phase 9 (calling-convention verdict), Phase 11 (RT-01 product-level reservability)]

# Actuals (chars/4 over the realized diff, 8f365b7..HEAD)
actuals:
  tokens: 3404
  tasks: 3
  commits: 2

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Interop types are checked two ways: a string test on the emitter's extern list, and a compile of the real header with static assertions"
    - "A flag decision is measured on optimised assembly of a real function: count the loop body's flag materialisation and the exit publish stores"

key-files:
  created:
    - test/lift/interop_check.c
    - test/lift/flag_cost.sh
  modified:
    - src/lift/corpus.zig
    - src/lift/profile_recomp32.zig
    - .planning/STATE.md
    - .planning/ROADMAP.md
    - .planning/REQUIREMENTS.md
    - .planning/phases/04-integer-flag-and-control-flow-lifting/04-09-SUMMARY.md

key-decisions:
  - "Eager per-flag i1 flags stay. The measured loops keep no flag work in their bodies after zig cc -O2 (loop_flag_insns=0 on both)."
  - "recomp32 is the only Phase 4 output profile; the base is a per-build option (OD-1)."
  - "The calling-convention verdict moves to Phase 9: the recomp32 profile passes every register through globals and needs no convention to be chosen (OD-3)."
  - "The RT-01 product-level reservability check moves to Phase 11 (pert) (OD-4). The harness check stays as the Phase 4 check."
  - "The extern-set test excludes LLVM intrinsic declares (@llvm.*): they depend on which operations a module uses and are not host interface."

patterns-established:
  - "Each extern line in profile_recomp32.zig names the recomp_types.h line it comes from; a Phase 6 change to one line re-checks that header line"
  - "The interop compile check fails, not skips, when the header directory is set but the header does not match the lifter's types (mutation tested: a 32-bit g_mem_base is rejected by the static assert)"

requirements-completed: [LIFT-01, RT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "The emitted externs and host declares equal the recomp32 list: eight registers as i32, g_mem_base as i64, the four flag words, g_cur_func, g_backedges, recomp_yield_hook, recomp_lookup and pe_recomp_unresolved (18 lines); the function is void(void) at its VA"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig: test interop: the emitted externs are exactly the recomp32 list, and the function is void()"
        status: pass
    human_judgment: false
  - id: D2
    description: "The header compiles with the lifter's extern types: static asserts on g_mem_base (ptrdiff_t), the registers and g_cur_func, recomp_func_t is void (*)(void); the address of g_flag_a and g_cur_func and a call through recomp_func_t compile"
    requirement: "RT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: test interop: recomp_types.h compiles with the lifter's extern types (PE_RECOMP_RECOMP32_DIR); compiled against thotd third_party/pcrecomp/runtime/recomp32"
        status: pass
      - kind: integration
        ref: "mutation: a header with int32_t g_mem_base fails interop_check.c (static assertion 4 == 8); a missing header directory fails the test"
        status: pass
    human_judgment: false
  - id: D3
    description: "Flag cost measured on a thotd loop: 0x0044343C (back edges 2) gives loop_insns=97 loop_flag_insns=0 exit_flag_stores=4 exit_popcnt=0; a second loop, 0x00425828, gives loop_insns=114 loop_flag_insns=0 exit_flag_stores=4 exit_popcnt=0"
    requirement: "LIFT-01"
    verification:
      - kind: scripted
        ref: "sh test/lift/flag_cost.sh thotd.exe 0x0044343C (and 0x00425828)"
        status: pass
    human_judgment: false
  - id: D4
    description: "Full suite green with and without the game file on fresh caches"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "zig build test --summary all (ungated): 356 of 367 passed, 11 skipped; zig build test --summary all -Dgame=thotd.exe with PE_RECOMP_RECOMP32_DIR: 366 of 367 passed, 1 skipped"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 2
plan_head_before: 8f365b7
plan_head_after: 95dcf74
status: complete
---

# Phase 4 Plan 09: Interop contract, flag-cost measurement and phase close-out

**Phase 4 closes. The recomp32 externs the lifter declares match thotd's `recomp_types.h` by a string test and by a compile of the real header; eager flags stay, on the measured loops (no flag work survives in either loop body after `zig cc -O2`); the full suite is green with the game file (366 of 367, one env-gated skip) and without it (356 of 367, 11 skipped).**

## Performance

- **Tasks:** 3 of 3 complete
- **Production commits:** `2c8261c` (interop test and extern comment), `95dcf74` (flag-cost script)
- **Duration:** not measured

## Accomplishments

- `src/lift/corpus.zig` gains `interop: the emitted externs are exactly the recomp32 list, and the function is void()`: the module emitted for one case (`mov eax, imm32; ret`) must declare exactly the 18 names in `expected_externs`, in order, and define `void @sub_<VA8>()`.
- `test/lift/interop_check.c` includes `recomp_types.h` from `PE_RECOMP_RECOMP32_DIR` and holds three static asserts and three uses (address of `g_flag_a`, address of `g_cur_func`, a call through `recomp_func_t`). The corpus test `interop: recomp_types.h compiles with the lifter's extern types` compiles it with `zig cc -c -std=c11`. With the variable unset it prints a skip line and passes; with it set and wrong it fails.
- `profile_recomp32.zig` names the `recomp_types.h` line behind each extern, so a Phase 6 change can re-check it.
- `test/lift/flag_cost.sh` lifts one function at base `0x00400000`, compiles the module with `zig cc -S -O2`, and counts loop flag work and exit stores on the assembly. It exits 1 on a lift refusal (the lifter's message is printed), 2 on bad usage or a function with no backward branch in the lifted CFG, and removes its temporary directory on exit.
- `STATE.md`, `ROADMAP.md` and `REQUIREMENTS.md` record the Phase 4 close-out (see Verification).

## Phase 4 success criteria: proof

| SC | Criterion (ROADMAP) | Proof | Result |
|----|---------------------|-------|--------|
| 1 | `lift --function` writes a `.ll` covering integer, flag and control-flow instructions, with no `target triple` line | corpus: 128 cases, 33,792 vectors agree with the native CPU (`lift corpus: 128 cases, 33792 vectors, harness and native oracle agree`); lint test `lift corpus: lint flags a banned word or a target line in code, and not in a comment`; CLI on thotd 0x0044343C: 0 `target` lines | proven |
| 2 | The `.ll` compiles with `zig cc -c -O2`, and the program gives the original's result for a chosen leaf function | env-gated: `thotd 0x00426E68: lifted matches the native CPU on 264 vectors (mask 0xC5)` and `thotd 0x0047694C: lifted matches the native CPU on 264 vectors (mask 0x1)`. The reference is the original bytes run on the native i386 CPU, not a recorded output file | proven |
| 3 | Rebase by HIGHLOW fixups; ImageBase in the manifest; same output at two bases; a missed fixup shows as a diff | 11 rebase unit tests in `src/pe/rebase.zig`; manifest exact-text test in `src/lift.zig`; corpus `shifted base b10000000` and `b20000000` (264 vectors each) match the native oracle on the rebased image; thotd 0x00426E68 at both bases matches. Negative controls (one skipped fixup) fault with SEGV at both bases, on the fixture and on thotd | proven; a missed fixup shows as a fault here, not a value diff (see Deviations) |
| 4 | No `nsw` or `nuw` on guest arithmetic; a test over the output | corpus: `lifted corpus output has no poison-generating keyword, and every ret publishes the flags` (the banned list includes `nsw nuw exact inbounds nneg disjoint samesign`); thotd 0x0044343C `.ll` has 0 matches | proven |
| 5 | IR through the recomp32 profile: `void sub_XXXXXXXX(void)`, globals `g_eax`..`g_ebp`, guest address `va + g_mem_base` | extern-set test (18 names); header compile check against thotd `recomp_types.h`; guest access is `inttoptr(load g_mem_base) + va` (`.ll` lines 78–79 in the thotd module) | proven at the type and compile level. A link against thotd's real host runtime is Phase 6, not tested here |

## Validation map (04-VALIDATION.md)

| Req / SC | Status | Test or command |
|----------|--------|-----------------|
| LIFT-01 / SC1 | green | `zig build test`: the corpus and the CLI tests (`lift tracer`, `lift refuses ...`) |
| LIFT-01 / SC1 instruction forms | green | corpus, each form against the oracle on fixed-seed vectors (128 cases) |
| SC2 thotd leaves | green (gated) | `zig build test -Dgame=...`: 0x00426E68 and 0x0047694C |
| RT-01 / SC3 rebase | green | `src/pe/rebase.zig` (11 tests), `lift corpus: shifted base ...` |
| RT-01 / SC3 shifted base, negative control | green | corpus and gated `thotd 0x00426E68 at 10000000 / 20000000` and the negative controls |
| SC4 | green | corpus poison-keyword test |
| SC5 | green | extern-set test and the gated header compile check |
| Determinism | green | `lift corpus: module text ... identical across two runs`; `CLI sub_10001000.ll ... identical across two runs` |
| Flag decision | recorded | `test/lift/flag_cost.sh` (below) |

## Flag decision (measured)

Hot-loop candidate `0x0044343C` (the plan's candidate) has backward branches in the lifted CFG: `b_00443453` and `b_0044346E` branch to themselves (`ir_backedges=2`). The function is two zeroing loops (`mov dword [eax], 0; add eax, 4; cmp eax, edx; jnz`) over 0x3000 bytes each, followed by a tail call. The script's output on the optimised assembly:

```
loop_insns=97 loop_flag_insns=0 exit_flag_stores=4 exit_popcnt=0
function=0x0044343C ir_backedges=2 asm_back_jumps=6
```

A second candidate, `0x00425828`, was taken from a sample of 15 analyze starts (the first with a backward branch and a lift that succeeds): `loop_insns=114 loop_flag_insns=0 exit_flag_stores=4 exit_popcnt=0`, `ir_backedges=2 asm_back_jumps=6`.

| Measure | 0x0044343C | 0x00425828 | Meaning |
|---------|-----------|-----------|---------|
| `loop_insns` | 97 | 114 | instruction lines from the first block label to the exit block |
| `loop_flag_insns` | 0 | 0 | setcc, pushf, lahf, sahf, popcnt, or any g_flag_ reference in the body |
| `exit_flag_stores` | 4 | 4 | stores to g_flag_k, _a, _b, _cf at the exit publish |
| `exit_popcnt` | 0 | 0 | popcnt left in the function |

**Decision: eager flags stay.** The rule from the plan holds: the script finds no flag work in either loop body (`loop_flag_insns=0`). In `0x0044343C`, I read the whole optimised assembly: the only flag-related instructions in its loops are the `cmp` and `je` that the loop's own branch needs, which the script does not count. The unread flag work the lowering emits (the with-overflow intrinsics, the ctpop calls, the flag-word packing) does not appear in that assembly; `-O2` removed it because no reader remains. `exit_popcnt` counts `popcnt` instructions only. The `0x0044343C` assembly has no bit-count expansion either, which I checked by reading it. The lazy-flag alternative is not needed in this phase, and the model is not switched (that would change plans 03 to 06).

**Caveats (recorded, not hidden):**
- The exit flags in both loops are constants after `-O2` (`movl $8`, `$582`, `$0`, `$0`): the last flag-setting instruction is the loop's `cmp`, whose result is always equal. The exit cost measured here is therefore the floor. A function whose exit flags depend on data was not measured; that is open item 8.
- Hotness was not profiled. The two loops are the candidate and one sampled function, chosen for a backward branch, not for run time.

## Interop names

Header names the lifter uses (all from thotd `recomp_types.h`): `g_eax`..`g_edi` (registers), `g_mem_base`, `g_flag_k`, `g_flag_a`, `g_flag_b`, `g_flag_cf`, `g_cur_func`, `g_backedges`, `recomp_yield_hook`, `recomp_lookup`, `RECOMP_RETADDR`, `RECOMP_YIELD_EVERY`.

**Names the phase had to add beyond the header:** one.
- `pe_recomp_unresolved(uint32_t)`: the header's `RECOMP_ICALL` prints `ICALL: unresolved` and continues, but lifted code must stop. Plan 05 added the name; the harness defines it (exit 3). Phase 6 confirms the name or picks the host's own.

Not interop: `declare void @llvm.trap()` and the `@llvm.*.with.overflow` and `@llvm.ctpop` declares are LLVM intrinsics; the extern test excludes them.

## Refused forms (refused by name, with the VA and reason; no file written)

- Divides: 8- and 16-bit `div` and `idiv` (`8- and 16-bit divide (Phase 4 deferred)`).
- `enter` (`Phase 4 has no use site`); BCD instructions (`BCD (not in Phase 4 set)`).
- Far control transfer: `retf` (opcode CA/CB; Zydis reports it as `ret`).
- 16-bit operand forms of push, pop, lea, ret imm16, pushf, popf, pushad and popa (the 66 prefix).
- Segment overrides: `fs` and `gs` (`Phase 9 TEB`), `cs`, `ss` (`not supported yet`), `es`, and segment register moves and system or segment instructions. `ds` is accepted (the flat default).
- `lock` prefix; `rep` on a non-string instruction; `rep` and `repne` together.
- Calls to an address that is not a function start known to analysis (import thunks), indirect jumps through an unlisted form, and jumps outside the code section.

## Masks (defined-flag masks in the corpus)

| Form | Mask | Compared |
|------|------|----------|
| add, sub, adc, sbb, cmp, neg, inc, dec | 0x8D5 | CF PF AF ZF SF OF (inc and dec keep CF, which is defined as unchanged) |
| and, or, xor, test | 0x8C5 | CF PF ZF SF OF (AF undefined) |
| not, mov, movzx, movsx, lea, xchg, push, pop, nop, setcc, ret | 0x8D5 | input flags passed through |
| shl, shr, sar, count 2 or more | 0x0C5 | CF PF ZF SF (AF and OF undefined) |
| shl, shr, sar, count 1 | 0x8C5 | CF PF ZF SF OF |
| rol, ror, rcl, rcr, count 2 or more | 0x0D5 | CF (the rest pass through) |
| rol, ror, rcl, rcr, count 1 | 0x8D5 | every defined flag |
| shift or rotate, masked count zero | 0x8D5 | nothing changed |
| mul, imul | 0x801 | CF OF |
| div, idiv | 0 | none (all undefined) |
| clc, stc, cmc | 0x001 | CF |
| pushfd / popfd round trip | 0x8DF (0xCDF for the DF case) | defined flags; IF and DF dropped (DF kept in the DF case) |
| thotd 0x00426E68 | 0x0C5 | intersection over every writer in the function |
| thotd 0x0047694C | 0x001 | intersection over every writer in the function |

## Verification

Environment: `zig 0.17.1` (both runs print `zig 0.17.1`), kernel `7.3.9-1-cachyos`.

- Ungated, fresh cache `/tmp/claude-1000/cache-sum-ungated`: `zig build test --summary all` exits 0. `Build Summary: 5/5 steps succeeded; 356/367 tests passed (11 skipped)`. The 11 skips are the env-gated tests with `PE_RECOMP_GAME` unset, `PE_RECOMP_RECOMP32_DIR` unset, and the oracle module's gated tests.
- Gated, fresh cache `/tmp/claude-1000/cache-sum-game`: `PE_RECOMP_RECOMP32_DIR=<thotd>/third_party/pcrecomp/runtime/recomp32 zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe --summary all` exits 0. `Build Summary: 5/5 steps succeeded; 366/367 tests passed (1 skipped)`. The one skip is `oracle: gamebios.dll BEGTEXT full compare`, which needs `PE_RECOMP_ORACLE_EXE` (unset here; it predates Phase 4).
- The interop compile check ran in the gated run (`lift corpus: interop_check.c compiled against .../runtime/recomp32`), not skipped.
- `zig build` ran before the CLI checks (`zig build --cache-dir /tmp/claude-1000/cache-build`, exit 0).
- The native oracle: `zig cc -target x86-linux-musl -static -O1 test/lift/oracle32.c` builds; `oracle32 --selftest` exits 0 on this kernel (stc sets CF, clc clears it).
- Measurement: `sh test/lift/flag_cost.sh thotd.exe 0x0044343C` exits 0 with the counts above; `0x0044343D` (not a start) exits 1 with `lift: 0x0044343d: not a function start found by analyze`; no argument exits 2. No `pe-recomp-flagcost` directory is left in `/tmp` after the runs.
- Repository: `git status` shows no game-derived file. `output/` (analysis dumps) is gitignored at the repo root.

## Deviations from Plan

**1. [Rule 1 - Plan scope] The extern test excludes `@llvm.` declares.** The plan asked for the emitted extern set to match the header list exactly. The flag and ALU lowering also declares LLVM intrinsics (`uadd.with.overflow`, `ctpop`, and others) whose set depends on which operations a module uses. The test checks host externals and host declares only, and the comment says so. Intrinsics are not host interface, so the check does not weaken the interop contract.

**2. [Rule 3 - Blocking] The first interop run failed on the intrinsic declares** (`extern #19 is 'declare { i8, i1 } @llvm.uadd.with.overflow.i8...'`). Fixed as in item 1; the rerun passed with 18 names.

**3. [Plan wording] The hot-loop candidate was used.** `0x0044343C` has backward branches, so no substitution was needed. A second function, `0x00425828`, was measured as well, from a sample of analyze starts, because one loop with constant exit flags is thin evidence. The script's refusal for a function with no backward branch (exit 2) was checked on `0x00415E6C` and `0x00412224`, which have no backward branch.

**4. [Instruction conflict] ROADMAP checkboxes.** The plan's STATE step said the verification step owns the ROADMAP checkboxes. The orchestrator's instruction for this plan asked for Phase 4 to be marked complete, its progress row set to 9/9 Complete with the date, and LIFT-01 and RT-01 marked Complete. The orchestrator instruction was followed. The plan checkboxes for 04-02 to 04-08 are also marked, since their SUMMARY files exist.

**5. [Ledger] The plan's close-out ledger (protocol 0c) was not written before the first commit of this plan.** `plan_head_before` is therefore the HEAD at the start of the session (`8f365b7`), and `commits: 2` is `git rev-list --count 8f365b7..HEAD` taken at SUMMARY write time.

**6. [Known from 04-08] The shifted-base negative control reports a fault, not a value difference.** The skipped fixup makes the lifted absolute access unmapped at the shifted base, so the run faults with SEGV. The test accepts a SEGV or a nonzero exit as the difference and fails on any other outcome. The plan's "a diff" is met as a fault.

## Open Items

1. **Phase 6 confirms `pe_recomp_unresolved`** (the one interop name the phase added) or picks the host's own name.
2. **Flag kinds other than 8 trap** (`llvm.trap` in `emitEntryUnpack`). Phase 6 adds the kinds the thotd host passes.
3. **DF is not published through FK_EFLAGS.** It is a function-local alloca, cleared at entry, assumed clear across guest calls. Phase 6 decides whether DF crosses the host boundary.
4. **Import thunks are refused by name** (direct call to a non-function-start). Phase 6 decides how imports are bridged.
5. **Indirect transfers resolve only through `recomp_lookup`.** `recomp_lookup_manual`, `recomp_lookup_import`, `RECOMP_EH_MISS` and `RECOMP_TRAP` are not lowered. Phase 6 and Phase 9.
6. **The calling-convention verdict is Phase 9's.** The recomp32 profile needs none (OD-1, OD-3).
7. **The RT-01 product-level reservability check is Phase 11's** (pert, OD-4).
8. **The flag measurement covers two loops whose exit flags are constant after `-O2`.** A function whose exit flags depend on data was not measured. If Phase 6 finds the exit stores costly, the lazy-flag alternative is the next step.
9. **The interop compile check is a type check, not a link.** The lifted module links against our own C harness (`test/lift/harness.c`). A link against thotd's runtime is Phase 6.
10. **16-bit one-operand `mul` and `imul`** are lowered by the generic code, but no corpus case covers them (only 8- and 32-bit forms are checked natively).
11. **Zydis undefined-flag exemptions** (OF after by-one shifts, AF after SBB, shl by a zero count) are in `corpus.zig`. They are Zydis data gaps, to be reported upstream; remove the exemptions if the data is fixed.
12. **Diagnostics print the emitted VA** (plan 02 open item 1).
13. **`relocs.walkBlocks` can return OutOfMemory on a non-file-backed relocation directory** (plan 02 open item 2).
14. **The oracle module test `oracle: gamebios.dll BEGTEXT full compare` is gated on `PE_RECOMP_ORACLE_EXE`** and was skipped here. It predates Phase 4.
15. `zig build test` prints `failed command: ... --listen=-` on success. This is the build runner's note; the exit status is 0.

## Interop, refusal, mask and measurement tables: where they are

The flag measurement is reproducible with `sh test/lift/flag_cost.sh <thotd.exe> <hexVA>`, using `./zig-out/bin/pe-recomp` (run `zig build` first). The interop check runs with `PE_RECOMP_RECOMP32_DIR=<thotd>/third_party/pcrecomp/runtime/recomp32 zig build test`.

## Known Stubs

None.

## Threat Flags

None beyond the plan's threat model. T-04-21: the measurement and interop outputs are fixed-format lines, and the lift output is byte-compared across runs (the determinism tests). T-04-22: `flag_cost.sh` writes only to its own `mktemp` directory and removes it through a `trap`; no game-derived file is written into the repository.

## Self-Check: PASSED

- Created files exist: `test/lift/interop_check.c` and `test/lift/flag_cost.sh` (`[ -f ]`).
- Production commits are ancestors of HEAD: `2c8261c` and `95dcf74` (`git merge-base --is-ancestor`); `git rev-list --count 8f365b7..HEAD` = 2 at SUMMARY write.
- Acceptance: `grep -c '_Static_assert' test/lift/interop_check.c` = 4; `grep -c 'external global i64' src/lift/profile_recomp32.zig` = 1; STATE.md has `eager` (4), `Phase 9` (2), `Phase 11` (3), `kind 8` (2) and eight `[Phase 4 P09]` decision lines.
- `git status --short` lists only the planning files and this SUMMARY; `.planning/state.json` is untouched.
