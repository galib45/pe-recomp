---
phase: 04-integer-flag-and-control-flow-lifting
plan: 06
subsystem: lift
tags: [lift, recomp32, llvm-ir, shift, rotate, rcl, rcr, mul, imul, div, idiv, trap, eflags, pushfd, popfd, pushad, popad, leave, df, corpus, native-oracle]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "recomp32 profile, eager i1 flags, ALU, moves, stack, CFG, calls (plans 01-05); native i386 oracle and corpus runner"
provides:
  - "src/lift/shift.zig: shl, sal, shr, sar, rol, ror, rcl, rcr with count masking and zero-count select; funnel-shift declares"
  - "src/lift/muldiv.zig: mul, imul (one, two and three operand), div and idiv (32-bit) with a trap before every fault; the value helpers for cwd, cdq, cwde, cbw live in x86.zig"
  - "src/lift/flags.zig: DF alloca (entry-block, initialised clear), packWord, packWordDf, unpackWord, loadDf, storeDf"
  - "src/lift/x86.zig: dispatch and lowering for the shift, multiply, divide, sign-extension, pushfd, popfd, pushad, popad, lahf, sahf, clc, stc, cmc, cld, std and leave forms; enter refused by name"
  - "src/lift/corpus.zig: 117 cases (13 shift and rotate, 12 multiply/divide/sign-extension, 12 flag and stack), a per-case vector constraint hook (Case.constrain), and a separate fault test"
affects: [04-07..04-09, Phase 5 (x87 reads the same flag model), Phase 6 (the FK_* kinds other than 8 and any host-written DF), Phase 9 (divide and other trap faults become guest exceptions)]

# Actuals (chars/4 over the realized diff 4801259..5076900, src only)
actuals:
  tokens: 16443
  tasks: 3
  commits: 3

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "A shift computes in i64 on a count of 0..63 and truncates, so no LLVM shift is ever poison; a masked count of zero selects the old destination and the old flags"
    - "A division checks its faults in IR before the division: a zero divisor, INT64_MIN / -1 (signed), and a quotient that does not fit 32 bits. Each fault is a llvm.trap block with a label numbered from the function's temporaries"
    - "A corpus case may rewrite its own vectors through Case.constrain, so a faulting-on-some-inputs instruction only sees inputs it can run; the faulting inputs run in their own test"
    - "A case that sets flags from a value that depends on the stack address (sub esp) cannot be compared: the harness and native stacks are at different addresses. Such frames use lea, which moves esp and writes no flags"

key-files:
  created:
    - src/lift/shift.zig
    - src/lift/muldiv.zig
  modified:
    - src/lift/flags.zig
    - src/lift/x86.zig
    - src/lift/corpus.zig
    - src/lift.zig
    - src/main.zig

key-decisions:
  - "Shifts run in i64 on the count minus one (masked to 0..63) for CF and on the count for the result; a count above the width is handled by truncation, not by an over-wide LLVM shift, so no select on the count is needed except the masked-zero case."
  - "Rotates use llvm.fshl and llvm.fshr with the count reduced by `and width-1` (the rotate's own definition); CF is set from the result even when the reduced count is zero, as Intel's pseudocode does."
  - "rcl and rcr are a closed form in i64: the width+1 bit value {CF, destination} is rotated by count mod (width+1) with a mask. This replaces the plan's bounded IR loop with a counter alloca: the closed form has no loop, no alloca and no poison, and it is what the corpus checks."
  - "Division flags are written as zero (undefined on x86); the division masks are 0, so no flag is compared for div or idiv."
  - "One-operand mul and div read their explicit source as operand 0 (Zydis lists visible operands first; the corpus confirms it for every form)."
  - "Constraint hook: Case.constrain is an optional function on the seven vector registers. writeVectors takes it as a fourth argument (three callers updated)."
  - "Fault cases run in their own test: both sides must end by a signal. The test prints both signals; the observed pair is SIGILL (lifted, from llvm.trap) and SIGFPE (native) for both cases."
  - "DF is a function-local alloca, initialised clear at entry. It is not packed on exit and not unpacked on entry (the FK_EFLAGS word has no DF bit in recomp32). DF is assumed clear across guest calls: a function that sets it (std) does not hand it back. pushfd and popfd read and write it, so a function that does std; pushfd sees DF set."
  - "The flag and stack-frame mask for pushfd uses 0x8DF, which is 0x8D5 plus bits 1 and 3 (the fixed bits the CPU holds at one and zero). It drops IF and DF, so the compare is on modelled bits. A DF case uses 0xCDF."
  - "enter is refused by name (`enter (refused: Phase 4 has no use site)`); 8- and 16-bit divide are refused by name (`8- and 16-bit divide (Phase 4 deferred)`), as the plan allowed."
  - "The corpus extra slot area moved from 96 to 128 to leave room for the 37 new cases; the fault cases occupy the slots after the extra slots."

patterns-established:
  - "The corpus mask is set per case in the table: every case has a flag_mask (the Case struct has no default), so no case compares an unset mask"
  - "A flag and stack test whose instruction sets flags from a stack address uses lea for the frame and compares only the input flags"
  - "The lifted and native fault pair is checked by signal: abnormal termination on both sides, the exact signal recorded in the test output"

requirements-completed: [LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "shl, sal, shr, sar, rol, ror, rcl and rcr lift for imm8, the constant 1 and cl counts, with the count masked to 5 bits and a masked count of zero leaving the destination and every flag unchanged"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: shl_eax_3, shl_al_1, shr_edx_4, shr_ecx_cl_or2, sar_ebx_31, sar_dx_5, sar_al_9, rol_eax_1, ror_ecx_7, rol_edx_cl_or2, rcl_bl_1, rcr_edi_cl_or2, shl_eax_cl_zero agree with the native oracle on 264 vectors each"
        status: pass
      - kind: unit
        ref: "src/lift/shift.zig: shift masks the count to 5 bits; zero count keeps the destination and every flag through select; rotates use fshl and fshr and rcl and rcr use no loop"
        status: pass
    human_judgment: false
  - id: D2
    description: "mul, imul (one, two and three operand), div and idiv lift; a zero divisor, the signed overflow and a quotient that does not fit reach llvm.trap before the division"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: mul_ecx, mul_cl, imul_ebx, imul_edx_esi, imul_edi_ecx_7 (mask 0x801), div_ebx, idiv_ecx, cdq_idiv_edi (mask 0, constrained vectors) agree with the native oracle"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig: fault cases fault_div_zero and fault_idiv_int_min: lifted harness ended by SIGILL, native oracle by SIGFPE (both abnormal)"
        status: pass
      - kind: unit
        ref: "src/lift/muldiv.zig: divide traps on a zero divisor and on a quotient that does not fit, before the division; signed divide adds the INT64_MIN / -1 check; no poison keyword"
        status: pass
    human_judgment: false
  - id: D3
    description: "cwd, cdq, cwde and cbw lift and write no flag"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: cdq, cwde, cwd (66 99), cbw (66 98) agree with the native oracle"
        status: pass
    human_judgment: false
  - id: D4
    description: "pushfd, popfd, pushad, popad, lahf, sahf, clc, stc, cmc, cld, std and leave lift; enter is refused by name"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: stc_ret, clc_ret, cmc_ret, sahf_only, lahf_only, sahf_lahf, pushfd_pop_eax, popfd_pushfd, std_cld, std_pushfd_df, pushad_popad, leave_frame agree with the native oracle; push and pop cases report esp_delta 0 on every vector"
        status: pass
      - kind: unit
        ref: "src/lift/x86.zig: enter is refused by name (Phase 4 has no use site); 8-bit divide is refused by name"
        status: pass
    human_judgment: false
  - id: D5
    description: "Every corpus case compares only the flags its instruction defines, through a per-case mask"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: masks mask_muldiv (0x801), mask_shift_multi (0x0C5), mask_shift_one (0x8C5), mask_rot_multi (0x0D5), mask_none (0), mask_cf (0x001) and mask_arith (0x8D5) on every case"
        status: pass
    human_judgment: false
  - id: D6
    description: "DF is an entry-block alloca, not part of FK_EFLAGS; its cross-call assumption is recorded"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/flags.zig: emitAllocas declares seven i1 allocas including %df, initialised false; packWordDf packs DF at bit 10; unpackWord reads it back"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig: std_pushfd_df reports DF set in the pushed word (agrees with the oracle)"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 3
plan_head_before: 4801259
plan_head_after: 5076900
status: complete
---

# Phase 4 Plan 06: Shifts and rotates, multiply and divide, flag-register and stack-frame forms

**Shifts, rotates, rcl and rcr, mul, imul, 32-bit div and idiv, the sign extensions, pushfd, popfd, pushad, popad, lahf, sahf, the flag operations and leave lift to recomp32 IR. Every division checks its faults before the division runs. The corpus is 117 cases and 30,888 vectors, all agreeing with the native i386 CPU under per-case masks; the two faulting cases end by SIGILL on the lifted side and SIGFPE natively.**

## Performance

- **Tasks:** 3 of 3 complete
- **Commits:** 3 (`d8bb4aa`, `251dbe3`, `5076900`)
- **Duration:** not measured

## Accomplishments

- **Shifts and rotates (`shift.zig`):** the count is masked to 5 bits first. Every shift runs in i64 on a count of 0..63, and the result is truncated, so an over-wide count gives zeros (shl, shr) or the sign fill (sar) without an LLVM shift out of range. A masked count of zero selects the old destination and the old flags. Rotates use `llvm.fshl` and `llvm.fshr`.
- **Multiply and divide (`muldiv.zig`, glue in `x86.zig`):** one-operand mul and imul at 8, 16 and 32 bits; two- and three-operand imul at 16 and 32 bits; 32-bit div and idiv. Each division checks a zero divisor, the signed INT64_MIN / -1 case, and that the quotient fits 32 bits. Each check is a `llvm.trap` block reached before the division, so no LLVM division is ever undefined.
- **Sign extension:** cwd, cdq, cwde and cbw, with no flag written.
- **Flag and stack forms (`flags.zig`, `x86.zig`):** pushfd and popfd (DF at bit 10; the fixed bits are ignored on pop), pushad and popad, lahf and sahf, clc, stc, cmc, cld, std, and leave. DF is a function-local alloca.
- **Corpus:** 117 cases (80 before this plan, 13 shift, 12 multiply and divide, 12 flag and stack). A per-case constraint hook (`Case.constrain`) keeps the divide vectors clear of the faults. The two fault cases run in their own test.

## Masks per count class

| Form | Count | Mask | Defined flags compared |
|------|-------|------|------------------------|
| shl, shr, sar | 2 or more (imm8 or cl) | 0x0C5 | CF PF ZF SF (AF and OF undefined) |
| shl, shr, sar | 1 (constant 1) | 0x8C5 | CF PF ZF SF OF |
| rol, ror, rcl, rcr | 2 or more | 0x0D5 | CF, and the others pass through (OF undefined) |
| rol, ror, rcl, rcr | 1 | 0x8D5 | every defined flag |
| any shift or rotate | masked count zero | 0x8D5 | every flag unchanged |
| mul, imul (one, two, three operand) | any | 0x801 | CF and OF |
| div, idiv | any | 0 | none (every flag undefined) |
| cdq, cwd, cwde, cbw, mov-style and flag-pass forms | any | 0x8D5 | every flag, as the input |
| clc, stc, cmc | any | 0x001 | CF |
| sahf, lahf, pushfd/popfd round trips | any | 0x8D5 | every defined flag |

The count of two or more is kept by `or ecx, 2` in the cases that use cl, so the low five bits are at least 2 on every vector.

## Constraint hook and fault cases

- **Hook:** `Case.constrain: ?*const fn (*[7]u32) void` rewrites a vector's registers (eax ecx edx ebx esi edi ebp) before it is written. `writeVectors` takes it as a fourth argument. Three constraints are in use:
  - `constrainDivEbx`: the divisor (ebx) is made odd, and edx is reduced modulo it, so edx:eax / ebx fits 32 bits.
  - `constrainIdivEcx`: edx is the sign of eax, and the divisor is odd and not -1.
  - `constrainIdivEdi`: the divisor (edi) is odd and not -1, for `cdq; idiv edi`.
- **Faulting cases** (`fault_cases`, not in the value run):
  - `fault_div_zero`: `xor ecx, ecx; div ecx`.
  - `fault_idiv_int_min`: `mov eax, 0x80000000; cdq; or ecx, -1; idiv ecx`. The quotient 2^31 does not fit.
- **Observed:** the lifted harness ends by **SIGILL** (from `llvm.trap`, which is `ud2`) and the native oracle by **SIGFPE**, for both cases. The test requires abnormal termination on both sides and prints the pair.

## DF assumption

DF lives in an entry-block alloca initialised clear. recomp32 keeps DF out of FK_EFLAGS, so it is not unpacked on entry and not published at an exit. The assumption is that **DF is clear at every function entry and exit**: a function that sets DF (std) does not hand it back to its caller. Only pushfd and popfd observe DF, and the corpus case `std_pushfd_df` checks that a function that sets DF sees it in the pushed word.

## Refused forms

- **8-bit and 16-bit divide** (`div`, `idiv` with an 8- or 16-bit source): refused by name, `8- and 16-bit divide (Phase 4 deferred)`. Unit test: `x86: 8-bit divide is refused by name`.
- **enter:** refused by name, `enter (refused: Phase 4 has no use site)`. Unit test: `x86: enter is refused by name`.
- **16-bit pushf and popf, pushad and popa with the 66 prefix:** refused by name (the prefix checks).
- **Two-operand imul at 8 bits:** refused (the form does not exist).

## Verification

Final run, fresh cache (`zig build test --summary all --cache-dir /tmp/claude-1000/cache-04-06-final`), exit 0:

```
lift corpus: zig 0.17.1
lift corpus: 117 cases, 30888 vectors, harness and native oracle agree
lift corpus: back-edge yield 281 over 18479736 back edges
lift corpus: fault_div_zero: lifted ended by ILL, native ended by FPE
lift corpus: fault_idiv_int_min: lifted ended by ILL, native ended by FPE
Build Summary: 5/5 steps succeeded; 338/349 tests passed (11 skipped)
test success
```

- The 11 skipped tests are the game-gated tests (`PE_RECOMP_GAME` unset), as in the earlier plans.
- Baseline before this plan: the 04-05 summary reports 326/337 tests (fresh cache) and 80 cases, 21,120 vectors. This session measured the plan-start state with the default cache as 271/279 root tests, exit 0, 80 cases, 21,120 vectors; the fresh-cache total was not re-measured before the plan.
- Grep acceptance (run in this session): `llvm.fshl` 3 and `llvm.fshr` 3 in shift.zig; `llvm.trap` 4 and `sdiv|udiv` 4 in muldiv.zig; `pushad|popad` 10 in x86.zig; `alloca i1` 11 in flags.zig (seven allocas, plus the test strings); `enter (refused` 2 and `Phase 4 deferred` 3 in x86.zig.
- No tracked `.exe`, `.ll` or `.o` file: `git ls-files | grep -E '\.(exe|ll|o)$'` is empty.

### Real thotd functions (CLI, output in scratch, not committed)

Run on the local `game/thotd.exe` with `pe-recomp lift --function`, after `zig build -Doptimize=ReleaseSafe` (the test step does not install the binary):

- `0x0047694C` (refused in 04-05 for imul): lifts, exit 0; `sub_1007694C.ll` compiles with `zig cc -c -O2 -Wno-override-module`, exit 0; no `nsw`, `nuw` or `exact`.
- `0x00426E68` (refused in 04-05 for shl): lifts, exit 0; `sub_10026E68.ll` compiles, exit 0; no poison keyword.

## Task Commits

1. **Task 1: shifts and rotates with count masking and zero-count select** — `d8bb4aa`. 13 shift and rotate cases; `shift.zig`; dispatch in `x86.zig`; the `Case.constrain` field and the fourth `writeVectors` argument are added here, unused until task 2.
2. **Task 2: multiply, divide and sign extension with traps on every fault** — `251dbe3`. The constraint hook, 12 multiply/divide cases, the fault cases and their test, the 8- and 16-bit divide refusal test.
3. **Task 3: flag-register and stack-frame forms; DF alloca** — `5076900`. 12 flag and stack cases; the DF alloca and pack/unpack helpers; `enter` refusal test.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Plan arithmetic] pushfd mask: 0x8DF is not "0x8D5 | DF 0x400"**
- **Found during:** Task 3 mask selection
- **Issue:** The plan says `and eax, 0x8DF` is 0x8D5 plus DF (0x400). The arithmetic is wrong: 0x8DF is 0x8D5 plus bits 1 and 3, and it contains no DF bit.
- **Fix:** Kept 0x8DF for the pushfd cases, which drops IF and DF. The DF case uses 0xCDF, which keeps bit 10.
- **Files:** `src/lift/corpus.zig`

**2. [Rule 1 - Test design] leave frame: sub esp replaced with lea esp**
- **Found during:** Task 3 corpus run (`MISMATCH case leave_frame`)
- **Issue:** `sub esp, 8` sets SF and AF from the stack address. The harness stack is at 0x70000000 and the native stack is elsewhere, so the flags differed (the oracle's EFLAGS field was 0x94, the lifted field 0x04). The esp delta was 0 on both sides; the mismatch was in the flags only.
- **Fix:** `lea esp, [esp-8]` moves esp by the same amount and writes no flag, so the compare is on the input flags. The case comment records why.
- **Files:** `src/lift/corpus.zig`

### Plan-scope and wording notes

- **Constraint mechanism:** the plan asked for divide vectors to be constrained without naming how. `Case.constrain` (an optional per-case function) was added in task 1 with its plumbing; the three divide constraints and the separate fault test came in task 2. Without the constraint, random dividends fault on native hardware.

- **rcl and rcr** are a closed form in i64 (the width+1 bit value rotated by count mod (width+1), masked), not the bounded IR loop with a counter alloca that the plan described. The closed form has no loop, no alloca and no poison, and the corpus checks the result. This is an implementation choice, recorded in `key-decisions`.
- **One-operand mul and div** read their explicit source as operand 0 (Zydis lists visible operands first). The corpus covers every form.
- **16-bit one-operand mul and imul** are lowered by the generic code, but no corpus case covers them. Only the 8-bit (`mul cl`) and 32-bit forms are checked natively.
- **Corpus slot area** moved from 96 to 128 (`extra_slot0`), with the fault cases after the extra slots. The fixture is laid out differently, and every existing case keeps its index.
- **`writeVectors`** gained a fourth argument (`constrain`); its three callers were updated.
- **Division masks** are 0 (no flag compared), since every flag is undefined on x86. The plan said the flags are written as 0 and masked out; both are done.
- **The `cases` table** keeps its existing indices: the new arrays are appended after `call_cases` (`base_cases ++ shift_cases ++ muldiv_cases ++ flag_cases`).
- **The `mask_none` (0) case** is a valid mask: the oracle prints `eflags & 0`, which is 0 on both sides.

## Issues Encountered

- **First corpus run after task 3:** one mismatch, `leave_frame`. Diagnosed with a standalone probe (native delta 0) and a temporary fixture dump (the case bytes were correct; the flags depended on the stack address). Fixed with `lea`; the temporary dump test was removed before the commit.
- **Stale CLI binary:** `zig build test` does not install `zig-out/bin/pe-recomp`. The first CLI run reported the old refusals; `zig build -Doptimize=ReleaseSafe` was needed before the thotd check.
- **`zig build test --test-filter`** is not accepted at the build level; the full suite was run instead.

## Open Issues (not fixed here)

1. **Diagnostics use the emitted VA** (plan 02 open item 1). Unchanged. The thotd refusals print the rebased VA (for example `0x10076961`).
2. **`relocs.walkBlocks` reports OutOfMemory for a non-file-backed relocation directory** (plan 02 open item 2). Unchanged; outside this plan's files.
3. **Non-8 flag kinds trap** (`llvm.trap` in `emitEntryUnpack`). Unchanged; Phase 6 adds the kinds.
4. **Calls to import thunks are refused by name** (plan 05 open item 4). Unchanged; Phase 6.
5. **DF is not published or unpacked** through FK_EFLAGS (recorded assumption). A host that sets DF before a call will see DF clear inside the lifted function; Phase 6 must decide whether DF crosses the host boundary.
6. **Division traps are `llvm.trap`** (SIGILL). Phase 9 turns them into guest exceptions; the plan's decision stands.
7. **16-bit one-operand mul and imul** have no corpus case (see Plan-scope notes).

## Threat Flags

None beyond the plan's threat model. Division faults (T-04-15) reach `llvm.trap` before any division runs (the zero, signed-overflow and quotient-range checks are in IR); shift counts (T-04-16) are masked to 5 bits before any shift. A word popped by popfd sets only the six status flags and DF; the fixed bits and the rest are ignored.

## Known Stubs

None.

## Self-Check: PASSED

- Commits exist and are ancestors of HEAD: `git rev-list --count 4801259..HEAD` = 3 (`d8bb4aa`, `251dbe3`, `5076900`).
- Files exist: `src/lift/shift.zig`, `src/lift/muldiv.zig`, `src/lift/flags.zig`, `src/lift/x86.zig`, `src/lift/corpus.zig`, `src/lift.zig`, `src/main.zig`.
- Final suite on a fresh cache: `zig build test --summary all --cache-dir /tmp/claude-1000/cache-04-06-final` exit 0; corpus 117 cases / 30,888 vectors agree; both fault cases end by a signal on both sides.
