# Phase 5 planning decisions: x87 floating-point lifting

Status: plans 05-01 to 05-07 written. The precision choice (05-01, checkpoint) is open and blocks every other plan.

Scope: LIFT-02 (ROADMAP Phase 5). The fast route: get the x87 functions that the thotd rendering path needs to lift, so the title run in 06-09 does not stop in x87 code.

## Summary

- The thotd scratch lift (06-08b) left 1,636 of 4,366 functions as fallbacks. 1,331 of them have x87 as their first refusal. The other 305 have a non-x87 first refusal (undecodable bytes, segment moves, BCD, port I/O and others). Phase 5 does not touch those 305.
- Measured on the 1,296 x87 fallbacks that the function list covers: 1,212 contain an x87 instruction in their own range, and 84 reach x87 through the lifter's own CFG (small `jmp`/`call` stubs). 35 fallback VAs are absent from the function list in the scratch folder. Those 35 are not explained yet (see Open items).
- Family coverage (below): groups G1 to G5 (loads, stores, conversions, constants and control, arithmetic, compares) together cover 1,205 of the 1,212 measured functions. G1 to G4 (no compares) cover 895.
- The five renderer writers (0x0058830D, 0x005894EC, 0x00589E40, 0x0058AB88, 0x0058B5AC) and their caller (0x0057CCE0) use only loads, stores, arithmetic, integer conversions, and the control-word and rounding forms. None uses a compare. So the writer gate sits in 05-05, after the arithmetic.
- Upper bound: if no x87 function has a second, non-x87 blocker, Phase 5 leaves about 305 fallbacks, down from 1,636. The thotd link then needs about 305 game-supplied bodies instead of 1,636 (06-08b open item 1). Secondary blockers can only be counted by lifting (05-07 measures this).

## Plan list

| Plan | Wave | Depends on | Objective | Unblocks (cumulative over measured x87 functions) |
|------|------|------------|-----------|---------------------------------------------------|
| 05-01 | 1 | none | Precision checkpoint: the user chooses (a) or (b); drift measured; policy file | none directly; blocks all others |
| 05-02 | 2 | 05-01 | Stack model and G1 forms: fld/fst/fstp m32, m64, m80; st(i); fxch; ffree. Tracer is `fld m64`, `fstp m64`, `ret` | 188 (G1 only) |
| 05-03 | 3 | 05-02 | Integer conversions: fild m16/m32/m64; fist and fistp m16/m32/m64 with RC rounding, integer indefinite, and the int64 shadow | 211 (G1 to G2) |
| 05-04 | 4 | 05-03 | Constants, fchs/fabs, fldcw/fnstcw, fninit, fwait, frndint, directed rounding for float stores | 239 (G1 to G3) |
| 05-05 | 5 | 05-04 | Arithmetic: add, sub, mul, div in all memory, register, reversed and popping forms, and integer-operand forms; writer gate on the thotd scratch copy | 895 (G1 to G4); the five writers and 0x0057CCE0 (gate) |
| 05-06 | 6 | 05-05 | Compares: fcom family, ftst, fnstsw, fcomi/fucomi family; per-function status word; cross-function measure | 1,205 (G1 to G5) |
| 05-07 | 7 | 05-06 | Optional rare forms (fsqrt, fprem, fyl2x, f2xm1, fscale, frstor, fnsave) under an oracle gate; repeatable coverage script; close-out numbers | 1,212 (G1 to G6), if the rare forms are lowered |

Waves are sequential: every plan changes `src/lift/x86.zig`, `src/lift/refuse.zig` or `src/lift/corpus.zig`, so the file-overlap rule puts each plan in its own wave (P5-09).

The unblock counts are the functions whose x87 instructions are all inside the cumulative groups. The exact per-function list is that rule applied to the function list. The writers are named above and in the writer table. Each plan's SUMMARY states the real count after its own gate, which replaces the estimate here.

## Precision options (P5-01)

**DECIDED 2026-12-18 by the user: option (b), double precision with documented drift.** Oracle rule (i): native reference runs with precision control at 53 bits, so lifted and native compare exactly; double-rounding differences against 64-bit precision are counted and named. 05-01 Task 2 is no longer a checkpoint. D-14 in 06-PLANNING-DECISIONS is marked superseded.

- **Option (a): exact 80-bit precision.** Lifted x87 values are `x86_fp80`. Results match the native CPU bit for bit, including `fild`/`fistp` qword and the CRT's 80-bit constants. The cost: the shared stack `g_st[8]` is `double` in the header and in thotd's host, and the 1,636 game-supplied C fallback bodies read it. Either the header and host change to `long double` (an ABI change to pcrecomp's header, not to pe-recomp), or every lifted-to-fallback call converts the stack. That is more work before the title run, and it is the harder direction to change later.
- **Option (b): double precision with documented drift.** The stack stays `double`, as the header and thotd's build already use it (thotd defines neither `RECOMP_X87_RING` nor `RECOMP_X87_LOCAL`). The header already has the fixes for the known gaps: the int64 shadow for `fild`/`fistp` qword, and `fp_ld80`/`fp_st80` for 80-bit memory operands. Results may differ from native in the last bit when an intermediate needed 64 bits (double rounding). The oracle can run native with precision control set to 53 bits, so the comparison is exact for the lifted arithmetic.

**Recommendation: (b).** Reasons: (1) the lifted code and the 1,636 fallback bodies share one stack, so (a) splits the state; (2) the header was built this way and already handles the cases that mattered (Nocturne's clipper, Gunman's AngleVectors); (3) it is the fastest route, which is the user's stated goal; (4) the drift probe in 05-01 measures what it costs. Going to (a) later still needs the shared-stack change, so (b) does not close that door.

The drift numbers come from `analysis/drift_probe.txt`, which 05-01 writes. The planner has not measured them.

## Decisions (P5-02 to P5-11)

- **P5-02 Stack shape.** The lifted code uses the header's shift model: `g_st[0]` is ST(0), a push shifts `g_st[0..6]` up one slot, a pop shifts down, and `g_fp_top` moves with them. The shadow `g_st_i64` shifts the same way. The globals are written eagerly on every change (as the eager flags and registers are), so a fallback C body that runs after a lifted function sees the same stack. Thotd does not define the ring or local variants, so the lifter uses the plain layout. The optimised variants are not used (cost measured in 05-07, not optimised).
- **P5-03 Integer results and shadow.** An out-of-range float or NaN stored by `fist`/`fistp` gives the x86 integer indefinite: 0x8000 (m16), 0x80000000 (m32), 0x8000000000000000 (m64). The range check is an explicit compare before any `fptosi`, because an out-of-range conversion is poison in LLVM. `fistp m64` uses the shadow only while `g_st[0]` equals `(double)shadow`, as the header's `fp_st0_to_i64` does. The header's own `(int64_t)` cast is not copied, since it is undefined for out-of-range values.
- **P5-04 Rounding.** RC (bits 10-11 of `g_fpu_cw`) selects `llvm.roundeven`, `llvm.floor`, `llvm.ceil` or `llvm.trunc`. Directed rounding for float stores is done by stepping the nearest float one ULP on the integer bit pattern, because LLVM has no direction-controlled `fptrunc`.
- **P5-05 Not modelled (named drift).** Tag word: `ffree` is a value no-op and `fnstenv`/`fnsave` write 0xFFFF tags. Exception status bits (IE, OE, ZE, DE, PE and so on) are not modelled, so a fixture cannot check them. `fwait` lowers to nothing. These are stated in the policy file and the test for each form.
- **P5-06 Status word per function.** The compare result lives in a per-function local, as the header keeps `_fpu_cmp` per function. A compare in one function read by `fnstsw` in another is not modelled. 05-06 Task 3 counts the thotd sites; a non-zero count is a named follow-up, not a hidden drift.
- **P5-07 Oracle output.** The native oracle prints an extra `fpu` line only for x87 cases. Integer output lines do not change, so the integer goldens hold.
- **P5-08 Rare forms are optional.** fsqrt, fprem, fyl2x, f2xm1, fscale, frstor and fnsave are 7 of the 1,212 measured functions. 05-07 Task 1 lowers each one only if its oracle gate passes. The default for the fast route: leave them refused. Their functions then stay fallbacks, which D-18 allows.
- **P5-09 Sequential waves.** See the plan list. Parallel waves would conflict on `src/lift/x86.zig`, `src/lift/refuse.zig` and `src/lift/corpus.zig`.
- **P5-10 Operand order by encoding.** The DC and DE encodings (the reversed and popping forms) are keyed by (opcode, reg field, destination). Each table entry has a native fixture. Mnemonic spelling is not trusted, because AT&T and Intel spellings swap `fsub`/`fsubr` and `fdiv`/`fdivr` for some encodings.
- **P5-11 Estimates.** The `estimate-calibration` tool is not used in this planning round. Each plan's estimate is an uncalibrated guess with confidence `low` (the same rule as 06-PLANNING-DECISIONS D-17).

Discretion choices: the lowering goes in a new module `src/lift/x87.zig`, called from `x86.zig lowerInsn`, so `x86.zig` does not grow another large family. Threat IDs run T-05-01 to T-05-13 and T-05-SC, in plan order.

## Measured coverage

Method: the thotd scratch lift's function list (`exe.lift.functions.json`, 10,666 functions) and the 06-08b fallback list. For each x87-first fallback, `pe-recomp disasm <va> --len <size>` (1,296 decoded: the rest are not in the function list). Counts are instructions and functions, from the scratch run; the planning round's scripts are not in the repo. 05-07 Task 2 repeats the measurement in `analysis/x87_mix.py`.

Totals: 98,736 instructions decoded; 30,707 of them x87; 1,212 functions with an x87 instruction in their own range; 84 without (CFG-reached, see Anomalies).

| x87 mnemonic | instructions | functions | group |
|---|---:|---:|---|
| fld | 7,665 | 1,110 | G1 |
| fstp | 5,287 | 1,052 | G1 |
| fmul | 5,064 | 645 | G4 |
| fxch | 4,872 | 656 | G1 |
| faddp | 1,943 | 402 | G4 |
| fadd | 1,323 | 479 | G4 |
| fsub | 777 | 240 | G4 |
| fnstsw | 616 | 314 | G5 |
| fcomp | 535 | 291 | G5 |
| fild | 528 | 166 | G2 |
| fmulp | 390 | 221 | G4 |
| fst | 366 | 244 | G1 |
| fchs | 320 | 225 | G3 |
| fldz | 162 | 102 | G3 |
| fistp | 158 | 76 | G2 |
| fld1 | 133 | 112 | G3 |
| fdiv | 107 | 80 | G4 |
| fsubr | 77 | 30 | G4 |
| fcompp | 75 | 29 | G5 |
| fdivp | 52 | 26 | G4 |
| fdivrp | 48 | 25 | G4 |
| fsubp | 40 | 19 | G4 |
| fsubrp | 39 | 18 | G4 |
| fwait | 27 | 13 | G3 |
| fldcw | 23 | 17 | G3 |
| fdivr | 18 | 14 | G4 |
| ffree | 13 | 5 | G1 |
| fnstcw | 10 | 9 | G3 |
| frndint | 7 | 6 | G3 |
| fidiv | 6 | 4 | G4 |
| fist | 3 | 3 | G2 |
| fimul | 3 | 3 | G4 |
| fabs | 2 | 2 | G3 |
| fcom | 2 | 1 | G5 |
| ftst | 2 | 1 | G5 (plan 05-06; counted in G3 in the first run, at most one function difference) |
| fldln2 | 2 | 2 | G3 |
| fyl2x | 2 | 2 | G6 |
| fiadd | 2 | 2 | G4 |
| fldl2e | 1 | 1 | G3 |
| f2xm1 | 1 | 1 | G6 |
| fscale | 1 | 1 | G6 |
| fninit | 1 | 1 | G3 |
| frstor | 1 | 1 | G6 |
| fnsave | 1 | 1 | G6 |
| fprem | 1 | 1 | G6 |
| fsqrt | 1 | 1 | G6 |

Groups: G1 loads, stores and stack (fld, fst, fstp, fxch, ffree). G2 integer conversions (fild, fist, fistp). G3 constants, control word and rounding (fld1, fldz, fldln2, fldl2e, fchs, fabs, fnstcw, fldcw, frndint, fwait, fninit). G4 arithmetic (fadd, fsub, fmul, fdiv and reversed and popping forms; fiadd, fimul, fidiv). G5 compares (fcom, fcomp, fcompp, fnstsw, ftst). G6 rare (fsqrt, fprem, fyl2x, f2xm1, fscale, frstor, fnsave). Not in the table because not x87: `sahf` and `lahf` are already lifted (Phase 4).

Cumulative coverage (functions whose x87 instructions are all in the cumulative groups):

| Through | Functions covered | Of |
|---|---:|---:|
| G1 | 188 | 1,212 |
| G1 to G2 | 211 | 1,212 |
| G1 to G3 | 239 | 1,212 |
| G1 to G4 | 895 | 1,212 |
| G1 to G5 | 1,205 | 1,212 |
| G1 to G6 | 1,212 | 1,212 |

Functions touching each group (any instruction): G1 1,162; G2 203; G3 369; G4 898; G5 314; G6 7.

Measured against the refusal table: the only non-x87 refusal classes that appear in the decoded x87 functions are `enter` (6 functions; level not checked here, 05-05's gate will show it) and none of the others (no `ss:` override, `push word`, byte or word divide, far transfer, `lock`, `int`, port I/O, segment-register move, `fs:`/`gs:` or SSE operand in those functions). Undecodable bytes and the CFG-reached functions are not covered by this check.

## Writer table

Mix from the scratch disassembly (x87 forms; all five writers and the caller have only G1 to G4 and G3 control/rounding forms, and no compare):

| VA | x87 forms (count) | Groups |
|---|---|---|
| 0x0057CCE0 (caller) | fstp 7, fild 6, fld1, fdiv, fld, fmul, fxch, fadd, fistp | G1 to G4 |
| 0x0058830D | fld 2, fwait, fnstcw, fldcw, frndint, fstp, fimul, fistp | G1 to G4 |
| 0x005894EC | fld 28, fistp 15, fmul 14, fxch 13, fstp 11, fsub 6, ffree 5, fild 3, fsubr 2, fidiv 2, fadd 2, fwait, fnstcw, fldcw, fld1, fmulp | G1 to G4 |
| 0x00589E40 | same mix as 0x005894EC | G1 to G4 |
| 0x0058AB88 | fld 2, fwait, fnstcw, fldcw, frndint, fstp, fimul, fistp | G1 to G4 |
| 0x0058B5AC | fld 2, frndint 2, fwait, fnstcw, fldcw, fstp, fimul, fistp | G1 to G4 |

Non-x87 instructions in the writers are Phase 4 forms, plus `enter` (level not checked here).

## Anomalies (named, not hidden)

- 35 fallback VAs are not in the scratch function list. Their cause is not known; the lifter's own list is the authority. 05-07 reports the count.
- 84 x87-first functions have no x87 instruction in their own JSON range. Their x87 is reached through the lifter's CFG, from a `jmp` or `call` that leaves the range (for example 0x00418CC0 jumps to 0x0043DAD0, which calls on into code with x87).
- 3 disassemblies stopped at their size end (0x004396BB, 0x004B864C, 0x005032EA). They are among the 84.
- The 06-08b SUMMARY's x87 cross-check count (1,627 refusal lines on 1,331 functions) is consistent with these numbers.

## Conflicts found in the repo

1. **ROADMAP vs STATE on the precision decision.** ROADMAP Phase 5 says the precision policy is decided "before the first x87 lift", and its own Phase 5 section already says the policy "is 64-bit doubles". STATE.md says "x87 precision policy is decided in Phase 7". STATE is stale against the ROADMAP's Open Decisions table, which places it in Phase 5. Not changed here.
2. **ROADMAP's pre-decided policy.** The ROADMAP Phase 5 section records the double policy as already decided. This plan treats it as a proposal and asks the user to confirm it (05-01 Task 2).
3. **06-PLANNING-DECISIONS D-14** says "x87 is not pulled in". The user's current instruction says Phase 5 is needed for the rendering path, so D-14 is superseded by this phase. The user should confirm.
4. **Uncommitted source changes.** At the start of this round, `git status` showed modified `src/config/config.zig`, `src/lift.zig`, `src/lift/corpus.zig` and `src/lift/whole.zig`. Those changes are not in the session's starting snapshot, and this round did not make them. Plans 05-02 to 05-07 edit `corpus.zig` and `refuse.zig`, so the executor must confirm the tree state first.
5. **Phase 6 linkage.** 06-09 (the title run) depends on 06-08b. Phase 5 changes the fallback set that 06-09 links against, so 06-09 should be re-run after 05-05 at least.

## Open items (could not be determined here)

- How many of the 1,331 x87 functions have a second, non-x87 blocker. Only lifting can show it (05-05 and 05-07 do).
- Whether the six `enter` sites are level 0 (the 06-08b lift lifts only level 0; anything else stays a fallback).
- Whether any writer has a non-x87 trap after its x87 forms. The 05-05 gate answers it.
- Whether any renderer compare reads a status word from another function (05-06 Task 3 answers it).
- Cost of the eager shift stack (a store of eight doubles per push and pop). Recorded in 05-07, not optimised here.
- The measured drift for option (b). 05-01 measures it; the probe is not run in planning.
- The 1,636-body link problem (06-08b open item 1) is not solved by Phase 5. Phase 5 reduces it to about 305 plus any secondary blockers.
- Whether thotd's title run needs x87 functions other than the renderer writers. That is 06-09's question.

## Success criteria mapping (ROADMAP Phase 5)

| Criterion | Where |
|---|---|
| 1. Precision policy written before the first x87 lift; lifted code follows it | 05-01 (checkpoint, file); each plan reads it; the fixtures check it |
| 2. fldcw rounding and truncation give expected results | 05-03 Task 2 and 05-04 Tasks 2 and 3 (RC fixtures) |
| 3. fcom family sets status bits; branches take the same path | 05-06 Tasks 1 and 2 (sahf and EFLAGS fixtures) |
| 4. Out-of-range float-to-integer gives 0x80000000; corpus outputs known | 05-03 Tasks 2 and 3 (indefinite fixtures); the per-function oracle re-check is Phase 7 |

## Estimates (uncalibrated, confidence low, P5-11)

| Plan | Tokens |
|---|---:|
| 05-01 | 14,000 |
| 05-02 | 120,000 |
| 05-03 | 90,000 |
| 05-04 | 100,000 |
| 05-05 | 110,000 |
| 05-06 | 100,000 |
| 05-07 | 90,000 |
| Total | 624,000 |

## What the user needs to decide

1. Option (a) or (b) at 05-01 Task 2. (Blocks everything.)
2. Whether to run 05-07 Task 1 (rare forms), or skip it for the fastest route. The default in the plan is "lower only if the gate passes", and the other tasks do not depend on it.
3. Confirm that D-14 in 06-PLANNING-DECISIONS is superseded.
4. Commit or set aside the uncommitted `src/` changes before the executor starts 05-02.
