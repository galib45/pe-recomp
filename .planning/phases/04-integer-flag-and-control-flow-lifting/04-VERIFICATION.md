---
phase: 04-integer-flag-and-control-flow-lifting
verified: 2026-12-17T00:00:00Z
status: gaps_found
score: 45/48 plan must-haves verified (3 warning or uncertain); RT-01 requirement not fully satisfied
behavior_unverified: 0
overrides_applied: 0
covered_files: [".planning/phases/04-integer-flag-and-control-flow-lifting/04-01-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-01-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-02-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-02-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-03-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-03-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-04-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-04-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-05-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-05-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-06-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-06-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-07-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-07-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-08-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-08-SUMMARY.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-09-PLAN.md", ".planning/phases/04-integer-flag-and-control-flow-lifting/04-09-SUMMARY.md", "src/analyze/inputs.zig", "src/lift.zig", "src/lift/alu.zig", "src/lift/cfg.zig", "src/lift/corpus.zig", "src/lift/emit.zig", "src/lift/flags.zig", "src/lift/game_test.zig", "src/lift/manifest.zig", "src/lift/muldiv.zig", "src/lift/profile_recomp32.zig", "src/lift/refuse.zig", "src/lift/shift.zig", "src/lift/strings.zig", "src/lift/x86.zig", "src/pe/rebase.zig", "src/x86/zydis_shim.h", "test/lift/flag_cost.sh", "test/lift/harness.c", "test/lift/interop_check.c", "test/lift/oracle32.c"]
covered_digest: "v4:sha256:56de03f8f2f059873e54eb90d25bc18c8f214e6251d27cfb01c7e64c563e69d9"
gaps:
  - truth: "RT-01: the whole guest range must be reservable at startup, otherwise the tool stops and names the range"
    status: failed
    reason: "No reservability check exists in the lift path. The only reservation is the test harness (test/lift/harness.c, MAP_NORESERVE 4 GB). The phase close-out defers this to Phase 11 under OD-4, but REQUIREMENTS.md still states it and still marks RT-01 complete."
    artifacts:
      - path: "src/lift.zig"
        issue: "no reservability check before emitting; lift never names a guest range"
      - path: ".planning/REQUIREMENTS.md"
        issue: "RT-01 marked [x] complete while a stated clause is deferred"
    missing:
      - "Either implement the check in lift (reserve base..base+SizeOfImage or refuse and name the range), or record an explicit override for RT-01's reservability clause in this file's overrides with accepted_by and accepted_at, and amend REQUIREMENTS.md to match"
  - truth: "RT-01: fixed mapping at 0x00400000 stays an opt-in mode"
    status: partial
    reason: "No separate fixed-mapping mode exists. --base 0x00400000 gives delta 0, which is the linked base, so the layout is reachable but is not an opt-in mode."
    artifacts:
      - path: "src/lift.zig"
        issue: "no fixed-mapping option; the 0x00400000 path is the zero-delta case"
    missing:
      - "Decide whether zero-delta at the linked base is the intended opt-in, and document it, or add the mode"
  - truth: "Plan 06: div and idiv lift"
    status: partial
    reason: "8- and 16-bit div and idiv are refused by name (src/lift/x86.zig:756, 'Phase 4 deferred'). Only 32-bit divide lowers. LIFT-01 covers integer instructions, so this is a scope reduction."
    artifacts:
      - path: "src/lift/x86.zig"
        issue: "line 756 refuses widths other than 32"
    missing:
      - "Lower 8- and 16-bit divide, or record the reduction as an accepted Phase 4 scope cut"
  - truth: "Plan 07: Zydis flag masks agree with the corpus masks for every corpus instruction"
    status: partial
    reason: "The agreement test exempts a set of (instruction, flag) pairs in src/lift/corpus.zig:1033. The exemptions are Zydis data gaps, so agreement is not complete."
    artifacts:
      - path: "src/lift/corpus.zig"
        issue: "exemptions table at line 1033 with per-instruction flag bits"
    missing:
      - "Report the exempted pairs upstream, or accept them as a recorded known gap"
  - truth: "Plan 04: analyze output is byte-identical before and after the Inputs refactor"
    status: uncertain
    reason: "Not re-diffed in this verification. The 04-04 SUMMARY records a before/after cmp on thotd, and the env-gated analyze pins pass in the gated run, but I did not reproduce the diff."
    artifacts:
      - path: "src/analyze/inputs.zig"
        issue: "shared helper; equivalence rests on the SUMMARY cmp"
    missing:
      - "Re-run the analyze output diff before and after the refactor"
  - truth: "ROADMAP Phase 4 SC5: lifted functions link into an existing pcrecomp-style host such as thotd-recomp's"
    status: partial
    reason: "Only a compile-time type check against thotd's recomp_types.h passes (interop_check.c). No link against thotd's runtime was tested; the 09 SUMMARY defers that to Phase 6."
    artifacts:
      - path: "test/lift/interop_check.c"
        issue: "compiles the header, does not link a lifted module into thotd"
    missing:
      - "Link test against thotd's host, or accept the deferral to Phase 6 explicitly"
deferred: []
advisory: []
behavior_unverified_items: []
coincidental_reliance_items: []
human_verification: []
---

# Phase 4: Integer, flag and control-flow lifting. Verification Report

**Phase Goal:** A user can lift a real leaf function to textual LLVM IR and run it natively, with the image rebased at build time so every absolute address in the lifted code is valid for the chosen base.
**Verified:** 2026-12-17
**Status:** gaps_found
**Re-verification:** No (initial verification)

## Test runs (observed in this session)

| Run | Command | Result |
|-----|---------|--------|
| Ungated | `zig build test --summary all --cache-dir <scratchpad>/cache-ungated` | exit 0. `Build Summary: 5/5 steps succeeded; 356/367 tests passed (11 skipped)` |
| Gated | `PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32 zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe --summary all --cache-dir <scratchpad>/cache-game` | exit 0. `Build Summary: 5/5 steps succeeded; 366/367 tests passed (1 skipped)` |

The skip counts match the 09 SUMMARY. The gated skip is `oracle: gamebios.dll BEGTEXT full compare`, which needs `PE_RECOMP_ORACLE_EXE` (unset). The ungated run skips 11 game-gated tests. The gated run produced these lines:
- `thotd 0x00426E68: lifted matches the native CPU on 264 vectors (mask 0xC5)`
- `thotd 0x0047694C: lifted matches the native CPU on 264 vectors (mask 0x1)`
- `thotd 0x00426E68 at 10000000` and `at 20000000`: lifted matches the native CPU on the rebased image
- Negative controls at both bases fault with SEGV
- `lift corpus: interop_check.c compiled against .../runtime/recomp32`

Flag-cost script: `sh test/lift/flag_cost.sh thotd.exe 0x0044343C` exits 0 with `loop_insns=97 loop_flag_insns=0 exit_flag_stores=4 exit_popcnt=0`, matching the SUMMARY.

## Goal achievement

The phase goal is achieved in substance. Leaf functions lift to textual `.ll` (`sub_<VA8>.ll`, recomp32 profile). The output compiles with `zig cc -c -O2`, runs in the C harness, and matches the native i386 oracle on fixed-seed vectors. The thotd leaves 0x00426E68 and 0x0047694C match on 264 vectors each. The image is rebased at build time from HIGHLOW fixups, and the shifted-base test passes at 0x10000000 and 0x20000000. The one clause not met is RT-01's reservability check (see Gaps).

## Observable truths and must-haves

Status key: VERIFIED = confirmed in code or by a passing named test. WARNING = partial or deviated, with evidence. UNCERTAIN = not reproduced in this session.

### Plan 01: tracer (LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 1 | `lift --function` on `mov r32, imm32; ret` writes `sub_<VA8>.ll`, exit 0 | VERIFIED | `lift tracer` test; corpus 128 cases |
| 2 | No `target triple` or `datalayout` line; `zig cc -c -O2 -Wno-override-module` accepts | VERIFIED | corpus lint test; corpus compiles every module |
| 3 | Other instruction exits 1 with `unsupported <mnemonic>`, no file | VERIFIED | `lift refuses` tests; `src/lift/refuse.zig` |
| 4 | Oracle and harness print identical result lines on fixed-seed vectors | VERIFIED | corpus 128 cases, 33,792 vectors agree; gated thotd 264 vectors |
| 5 | Single-block tracer extended without rewrite | VERIFIED | later plans extend the same path (`src/lift.zig`, `src/lift/x86.zig`) |

### Plan 02: rebase (RT-01, LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 6 | HIGHLOW sites patched by delta; ImageBase set to chosen base | VERIFIED | `src/pe/rebase.zig` test "(a)" |
| 7 | Named refusals: DIR64 with delta, zero-fill or straddling site, unaligned base, base+SizeOfImage above 4 GB, no reloc directory | VERIFIED | tests (c) and (e): ZeroBase, NotAligned, ImageTooLarge, UnsupportedRelocType, NoRelocDirectory, SiteStraddlesSection, SiteOutsideFile, NotFileBacked (11 rebase tests) |
| 8 | Default 0x10000000; `--base` overrides config | VERIFIED | `default_base` in `src/lift.zig:26`; tests around `src/lift.zig:788` and `:914` |
| 9 | Manifest fixed key order; `image.exe` only when delta nonzero | VERIFIED | `src/lift.zig:832-843` key list; `image_written=0` test at `src/lift.zig:978` |
| 10 | Function VA given linked, emitted at linked+delta; file name uses emitted VA | VERIFIED | `sub_10001000.ll` identical-across-runs test (gated run and CLI) |
| 11 | Single profile; base is per-build option | VERIFIED | one `profile_recomp32.zig`; base only via `--base`/config |

### Plan 03: flags, ALU, moves (LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 12 | Flags as entry-block `alloca i1`, packed at exit | VERIFIED | `src/lift/flags.zig` (2 `llvm.trap` and i1 allocas); corpus flag publication |
| 13 | Listed integer forms match oracle under defined-flag masks | VERIFIED | corpus 47 cases at plan 03 end; 128 cases at phase end |
| 14 | adc and sbb use xor-based overflow, not carry-free intrinsics | VERIFIED (behaviour) | adc and sbb corpus cases match the oracle. The formula text was not read line by line. |
| 15 | Entry unpacks kind 8 only; other kinds trap | VERIFIED | `src/lift/flags.zig` kind check branches to `llvm.trap` |
| 16 | Memory via `getelementptr i8` off `inttoptr` of g_mem_base, no inbounds | VERIFIED | `src/lift/x86.zig`; banned-word lint covers `inbounds` |

### Plan 04: CFG, jumps, tail calls (LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 17 | `lift` accepts only analyze function starts; else `not a function start found by analyze` | VERIFIED | `src/lift.zig` (message present); CLI run in 09 SUMMARY |
| 18 | Recursive-descent CFG; tail call into a function start; outside code section exits 1 | VERIFIED | `src/lift/cfg.zig` (548 lines) |
| 19 | 16 jcc forms and loop family match oracle | VERIFIED | corpus cases jo..jg (16), loope, loopne, jecxz |
| 20 | Tail call emits `musttail call` then `ret void` and matches oracle | VERIFIED | `musttail` in `src/lift/emit.zig` (2 hits); tail corpus cases |
| 21 | `ret imm16` adds 4 + imm16 to esp before publish | VERIFIED | `lowerRet` in `src/lift/x86.zig`; corpus cases |
| 22 | analyze output byte-identical after Inputs refactor | UNCERTAIN | `src/analyze/inputs.zig` shared; 04-04 SUMMARY records a cmp; not re-diffed here |

### Plan 05: calls, indirect, switch, back edges (LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 23 | Direct call stores/pushes/calls/reloads regs and flags, restores g_cur_func | VERIFIED | `call_direct_add11` corpus case; g_cur_func check |
| 24 | Indirect target not in dispatch stops with distinct exit | VERIFIED | corpus test: exit 3, stdout `unresolved 0x00402010`; `pe_recomp_unresolved` in `src/lift/profile_recomp32.zig` |
| 25 | Table-form jmp reads table at run time; switch over entries | VERIFIED | `switch_and3` corpus; site resolved at 0x004014C3. Deviation: 4 entries, not 3 (plan's `and eax, 3` reads four). |
| 26 | Back edge increments g_backedges; yield hook each 0x10000th back edge | VERIFIED | `src/lift/profile_recomp32.zig:54-55`, `RECOMP_BACKEDGE` semantics in 05 SUMMARY |
| 27 | g_cur_func set at entry and restored after every call | VERIFIED | corpus g_cur_func check. Deviation: a tail jump does not restore it (`RECOMP_ITAIL`), as the plan did not state. |
| 28 | Corpus cases for direct call, indirect, memory indirect, switch, back-edge yield match oracle | VERIFIED | corpus cases in plan 05 set |

### Plan 06: shifts, mul/div, frame ops (LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 29 | Shifts and rotates for imm8, 1 and cl, count masked to 5 bits, zero count is a no-op | VERIFIED | `src/lift/shift.zig`; per-count masks in the corpus |
| 30 | mul, imul, div, idiv lift; zero divisor or overflow reaches `llvm.trap` | WARNING | `src/lift/muldiv.zig` (4 `llvm.trap`); 32-bit only. 8/16-bit divide refused, `src/lift/x86.zig:756` |
| 31 | cwd, cdq, cwde, cbw, pushfd, popfd, pushad, popad, lahf, sahf, clc, stc, cmc, cld, std, leave lift | VERIFIED | `src/lift/x86.zig`; corpus cases. 16-bit operand forms refused (see plan 07). |
| 32 | Corpus compares only defined flags per case mask | VERIFIED | mask table in 09 SUMMARY; corpus runner |
| 33 | DF is an entry-block alloca, assumed clear across calls, recorded | VERIFIED | 06 SUMMARY deviation text; open item 3 in 09 SUMMARY |

### Plan 07: decoder export, strings, refusals (LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 34 | Decoder exports attributes, operand/address width, memory segment, Zydis flag masks | VERIFIED | `src/x86/zydis_shim.h:30,47,48` |
| 35 | String ops with rep, repe, repne at 8/16/32 bits, element-by-element, no memcpy | VERIFIED | `src/lift/strings.zig` (249 lines); corpus string cases |
| 36 | Unlisted and refused forms exit 1 with `unsupported <mnemonic>: <reason>`, no file | VERIFIED | `src/lift/refuse.zig` (195 lines); refusal tests |
| 37 | fs and gs refused; es flat; lock refused | VERIFIED | refused list in 07 SUMMARY; `refuse.zig` |
| 38 | Zydis flag masks agree with corpus masks for every corpus instruction | WARNING | exemptions table `src/lift/corpus.zig:1033`; 8 mask pairs exempted (Zydis data gaps) |

### Plan 08: determinism, thotd, shifted base (RT-01, LIFT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 39 | Same input gives byte-identical `.ll`, manifest, `.o` | VERIFIED | "module text identical across two runs" and "CLI sub_10001000.ll identical" tests; suite green |
| 40 | No poison keyword, no target or datalayout line in output | VERIFIED | corpus lint test; `src/lift/muldiv.zig:156`, `shift.zig:218`, `strings.zig:234` |
| 41 | thotd 0x00426E68 and 0x0047694C match native on every vector | VERIFIED | gated run lines 24-25 |
| 42 | Shifted base 0x10000000 and 0x20000000 match native on rebased image | VERIFIED | gated run lines 27, 29; corpus shifted-base lines |
| 43 | Negative control (one skipped fixup) gives a difference | VERIFIED | gated run lines 26, 28 and corpus controls fault with SEGV. The difference is a fault, not a value diff (08 SUMMARY deviation 6). |
| 44 | Game files only in test-created temp dirs; none in repo | VERIFIED | `git status` shows no game-derived file; `output/` gitignored |

### Plan 09: interop, flag cost, close-out (LIFT-01, RT-01)

| # | Must-have | Status | Evidence |
|---|-----------|--------|----------|
| 45 | Emitted externs are exactly the recomp32 header names; header compiles with lifter types | VERIFIED | corpus interop test (18 names); gated run `interop_check.c compiled` |
| 46 | Flag decision recorded from a measured hot loop | VERIFIED (caveat) | `flag_cost.sh` reproduced: `loop_flag_insns=0`. Caveat: exit flags constant after `-O2`; only two loops measured. |
| 47 | Close-out records deferrals (calling convention to Phase 9, reservability to Phase 11) and interop names | VERIFIED | 09 SUMMARY open items 1-15 |
| 48 | Full suite green with and without the game file; STATE.md updated | VERIFIED (suite) | both runs exit 0. STATE.md was not read in this verification. |

Score: 45 VERIFIED, 3 WARNING or UNCERTAIN (plans 04 truth 22, 06 truth 30, 07 truth 38), 0 FAILED among plan truths. The requirement-level RT-01 clause below is the blocker.

## Requirements coverage

| Requirement | Source plans | Description | Status | Evidence |
|-------------|--------------|-------------|--------|----------|
| LIFT-01 | 01-09 | Lifts integer, flag and control-flow instructions to textual LLVM IR | SATISFIED (scope caveats) | Phase 4 instruction set verified by corpus (128 cases, 33,792 vectors). Refused by name, exit 1: 8/16-bit divide, 16-bit operand forms, `retf`, `enter`, BCD, fs/gs/cs/ss overrides, lock, x87/SSE/MMX (Phase 5+). |
| RT-01 | 02, 08, 09 | Build-time HIGHLOW rebase; default 0x10000000; ImageBase in manifest; the whole guest range must be reservable at startup, otherwise the tool stops and names the range; fixed 0x00400000 stays opt-in | NOT SATISFIED (reservability clause) | Rebase, default base, manifest, and shifted-base proof verified. Reservability check absent from the lift path (only the harness reserves, `test/lift/harness.c`). Deferred to Phase 11 under OD-4, but REQUIREMENTS.md still claims complete. Fixed-mapping opt-in mode not implemented. |

Orphaned requirements: none. ROADMAP Phase 4 maps LIFT-01 and RT-01 only; both appear in plan frontmatter.

## Anti-patterns and debt markers

- No `TBD`, `FIXME`, or unreferenced `TODO` in the phase files.
- `XXX` appears in `src/lift/ir.zig:72` and `test/lift/flag_cost.sh:38` as a format placeholder (`sub_XXXXXXXX`) and an mktemp template. These are not debt markers. Info only.
- Poison-keyword strings in `src/lift/muldiv.zig`, `shift.zig`, and `strings.zig` are lint lists, not emitted code. Info only.

## Human verification

None required for the Phase 4 goal. The gaps below need a decision, not a human run.

## Gaps summary

**BLOCKER: RT-01 reservability.** The requirement says the tool must check that the whole guest range is reservable at startup and name the range otherwise. The lift path does not check it. The close-out defers it to Phase 11 (OD-4), but REQUIREMENTS.md still marks RT-01 complete. The decision is yours. Either:
1. implement the check in `lift` (reserve `base..base+SizeOfImage` or exit 1 naming the range), or
2. accept the deferral as an override in this file's frontmatter:

```yaml
overrides:
  - must_have: "RT-01: the whole guest range must be reservable at startup, otherwise the tool stops and names the range"
    reason: "Deferred to Phase 11 (OD-4); the harness check is the Phase 4 proof"
    accepted_by: "<name>"
    accepted_at: "<ISO timestamp>"
```

and amend REQUIREMENTS.md to show the deferral. Until one of those happens, the phase cannot be marked `passed`.

**WARNING items:**
- Fixed-mapping 0x00400000 opt-in mode (RT-01) is not a separate mode. Zero-delta at the linked base is the only route.
- 8- and 16-bit divide and idiv are refused (plan 06 truth, LIFT-01 scope).
- Zydis flag-mask agreement has exempted pairs (plan 07 truth).
- analyze output identity after the `Inputs` refactor was not re-diffed (plan 04 truth).
- ROADMAP SC5 link into a thotd-style host is a type check only; the link is Phase 6.

Info: pe_recomp_unresolved is an interop addition for Phase 6 to confirm. DF is not published across the host boundary. Tail jumps do not restore g_cur_func. Flag-cost evidence covers two loops with constant exit flags.

Repository state at verification: `git status` shows only the pre-existing `.planning/ROADMAP.md` (modified) and `.planning/state.json` (untracked). This report is the only file this verification adds. Nothing is committed.

---

_Verified: 2026-12-17_
_Verifier: the agent (gsd-verifier)_
