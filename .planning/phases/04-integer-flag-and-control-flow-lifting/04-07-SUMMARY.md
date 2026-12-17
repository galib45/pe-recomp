---
phase: 04-integer-flag-and-control-flow-lifting
plan: 07
subsystem: lift
tags: [lift, recomp32, decoder, zydis, string-instructions, rep, refusal, eflags, native-oracle]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "recomp32 profile, eager i1 flags, ALU, shifts, mul and div, CFG, calls, native i386 oracle and corpus (plans 01-06)"
provides:
  - "pe_insn and pe_operand export attributes, operand and address widths, the memory segment and the Zydis accessed-flag masks (968 and 72 bytes)"
  - "src/lift/strings.zig: movs, stos, lods, scas and cmps at 8, 16 and 32 bits with rep, repe and repne as element loops"
  - "src/lift/refuse.zig: one refusal table checked before any handler; every refusal prints lift: 0x<VA8>: unsupported <mnemonic>: <reason>"
  - "corpus: 128 cases and 33,792 vectors (11 string cases) and a test that the decoder's undefined flags are not compared by any case mask"
affects: [Phase 5 (x87 is refused by name until then; the refusal table names it), Phase 6 (trap and port forms refused by name; DF and the host boundary), Phase 9 (fs and gs refused; far transfers and the TEB)]

# Actuals (chars/4 over the realized diff b20434e..416f2f0, src and test)
actuals:
  tokens: 11533
  tasks: 3
  commits: 4

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "A rep loop is three IR blocks (top, body, done) inside the instruction's own VA, so string labels never collide with other instructions"
    - "A flag mask is checked against the decoder: for every status flag, the last instruction that wrote it must not leave it undefined when the case compares it (exemptions are named and explained)"
    - "Refusals read decoder attributes (prefixes, segments, widths) and, where Zydis sets no attribute, the instruction bytes (rep on repz ret, retf)"

key-files:
  created:
    - src/lift/strings.zig
    - src/lift/refuse.zig
  modified:
    - src/x86/zydis_shim.h
    - src/x86/zydis_shim.c
    - src/x86/decode.zig
    - src/lift/x86.zig
    - src/lift/emit.zig
    - src/lift/corpus.zig
    - src/lift.zig
    - src/main.zig

key-decisions:
  - "The lifter's rep loop counts through %r_ecx and the pointers through %r_esi and %r_edi, the same allocas the rest of the lift uses. Element access is element by element, never a bulk copy, so an overlapping copy matches the CPU (rep_movsd_overlap)."
  - "Zydis reports the string forms in ISA set I386 (movsd, measured), not I86. The dispatcher accepts both; the SSE2 movsd and cmpsd are refused earlier by the SSE class."
  - "F2 (repne) on movs, stos and lods repeats like F3. The native CPU agrees: repne_movsb matches on every vector. The lift treats F2 and F3 the same for those three forms."
  - "es is flat memory (assumption A5). Segment-register writes are refused, so es cannot change inside a lifted function. fs and gs are refused (Phase 9 TEB), and so are cs and ss overrides (kept refused as before)."
  - "Refusal reasons are fixed strings in one table. The class table is checked before the prefix and operand checks, so les and lds give their class reason and a mandatory SSE prefix gives the SSE reason."
  - "Counts are bounded by the corpus constraint hook (regs[1] &= 0x1F), not by an `and ecx` in the case bytes. An `and` before a compare would write flags and change what the case compares."
  - "The corpus extra slot base moved from 128 to 144 to fit 11 string cases; case indices did not change."

patterns-established:
  - "Corpus string cases bound their pointers in `.data` (RVA 0x2000, 512 bytes): sources in 0x402000 to 0x40207F, destinations in 0x402080 to 0x4020FF, clear of the call cell at 0x4021F0."
  - "Refusal tests decode a byte sequence at 0x00401005 (after mov eax, 0) and assert the exact line the CLI prints, the exit code 1 and that no sub_*.ll exists."

requirements-completed: [LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "Decoder exports attributes, widths, the memory segment and the Zydis accessed-flag masks, with the layout asserted on both sides"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/x86/decode.zig: decode exports attributes, widths, segment and flag masks (add flags, rep movsd REP attribute, mov eax, fs:[0] FS attribute and segment)"
        status: pass
      - kind: unit
        ref: "src/x86/decode.zig: @sizeOf(Insn) == 968; @sizeOf(PeOperand) == 72; static_assert in zydis_shim.c"
        status: pass
    human_judgment: false
  - id: D2
    description: "movs, stos, lods, scas and cmps at 8, 16 and 32 bits with rep, repe and repne match the native CPU; overlapping copy and DF direction included"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: rep_movsd_fwd, rep_movsd_overlap, rep_stosb, rep_stosw_66, repne_scasb, repne_scasw_66, repe_cmpsb, repe_cmpsd, repne_movsb, lodsd_once, movsb_df_set agree with the native oracle (128 cases, 33,792 vectors)"
        status: pass
      - kind: unit
        ref: "src/lift/strings.zig: formOf reads the element width; a rep movs lowers to a loop with a zero-count test and a DF step; repne scasb exits on ZF set, repe cmpsb on ZF clear"
        status: pass
    human_judgment: false
  - id: D3
    description: "Every form in the refusal list is refused by name with its reason, prints the VA, exits 1 and writes no file; es is lifted as flat memory"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/refuse.zig: refuse: every class in the table refuses its form with its reason (38 rows); refuse: the forms the lift covers are not refused"
        status: pass
      - kind: integration
        ref: "src/lift.zig: lift refuses each form in the refusal list by name with its reason, exits 1 and writes no file (18 forms, exact line, no output file)"
        status: pass
      - kind: integration
        ref: "src/lift.zig: lift lowers an es-prefixed load as flat memory"
        status: pass
    human_judgment: false
  - id: D4
    description: "The decoder's flag masks agree with the corpus masks: no case compares a flag that its last writer leaves undefined, except named exemptions"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: the decoder's undefined flags are never compared by a case mask"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 4
plan_head_before: b20434e
plan_head_after: 416f2f0
status: complete
---

# Phase 4 Plan 07: Decoder export, string instructions, and the refusal table

**The decoder exports attributes, widths, the memory segment and the Zydis flag masks; string instructions lift element by element with rep, repe and repne; every form outside the Phase 4 set is refused by name with its reason and writes no file. The corpus is 128 cases and 33,792 vectors, and the harness agrees with the native i386 CPU on all of them.**

## Performance

- **Tasks:** 3 of 3 complete
- **Task commits:** 4 (`549a49e`, `85e9599`, `b8002b2`, `416f2f0`; the last is a test-assertion fix)
- **Duration:** not measured

## Accomplishments

- **Decoder (task 1):** `pe_operand` gains `mem_segment` (72 bytes); `pe_insn` gains `attributes`, `operand_width`, `address_width` and the five accessed-flag masks (968 bytes). The C static asserts and the Zig mirror tests pin both sizes. `decode.zig` names the `ZYDIS_ATTRIB_HAS_*` bits and the CPUFLAG bit positions, and adds `hasAttr` and `cpuFlagMasks`.
- **Strings (task 2):** `strings.zig` lowers movs, stos, lods, scas and cmps at 8, 16 and 32 bits. Each iteration is one element; DF steps the pointers; scas and cmps set flags as a compare. A rep form is three IR blocks (top, body, done): a zero count does nothing, and repe and repne stop on ZF. No bulk-copy intrinsic is used.
- **Refusals (task 3):** `refuse.zig` holds the table. `lowerInsn` and `checkBranch` both call `refuse.check` before any handler. The byte-level prefix scan now keeps only the operand-size prefix; every other prefix is read from the decoder attributes, or from the instruction bytes where Zydis sets no attribute.

## Decoder flag masks compared with the corpus

The corpus test walks every case's instructions and, for each status flag, takes the last instruction that wrote it. A case may not compare a flag that instruction reports undefined. Results:

- **Corpus masks corrected (8 cases, plan 04-06 table).** `and` and `or` leave AF undefined, so these masks no longer compare it: `sahf_lahf`, `pushfd_pop_eax`, `popfd_pushfd`, `std_pushfd_df`, `shl_eax_cl_zero` and `switch_and3` now use 0x8C5; `rol_edx_cl_or2` and `rcr_edi_cl_or2` now use 0x0C5. The native CPU matched both before and after, so the values did not change; the masks now match the defined set.
- **Decoder disagreements (exempted, named in the test with reasons).** These are findings about the decoder data, not corpus errors. The native CPU matches the lift on every vector for each one:
  - `shl_al_1`, `rol_eax_1`, `rcl_bl_1`: Zydis reports OF undefined for the by-one (D0 and D1) forms. The SDM defines OF for a count of one.
  - `sbb_ah_cl`: Zydis reports AF undefined for SBB. The SDM defines AF for SBB.
  - `shl_eax_cl_zero`: the count is zero on this case, so OF is unchanged from the `and` before it; the decoder's OF describes a count above zero.

## Refusal results

- **Unit table:** 38 rows in `refuse.zig`, each a byte sequence and its reason. The test also asserts that the forms the lift covers are not refused (es, ds, add, rep on a string, a stack load).
- **CLI table:** 18 forms in `lift.zig`, each run through `runWith`: exit 1, the exact `lift: 0x00401005: unsupported <mnemonic>: <reason>` line, and no `sub_00401000.ll`.
- **Positive case:** `26 8B 00` (mov eax, es:[eax]) lifts with exit 0.

## Verification

`zig build test` after each task (default cache), exit 0 each time. The corpus line after task 2 and after task 3:

```
lift corpus: zig 0.17.1
lift corpus: 128 cases, 33792 vectors, harness and native oracle agree
lift corpus: back-edge yield 281 over 18479736 back edges
lift corpus: fault_div_zero: lifted ended by ILL, native ended by FPE
lift corpus: fault_idiv_int_min: lifted ended by ILL, native ended by FPE
```

Final run, fresh cache, with the thotd gate set (`zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe --summary all --cache-dir /tmp/claude-1000/cache-04-07-final`), exit 0:

```
Build Summary: 5/5 steps succeeded; 358/359 tests passed (1 skipped)
test success
```

The one skipped test is `oracle: gamebios.dll BEGTEXT full compare` (oracle_test.zig:352). It needs `PE_RECOMP_ORACLE_EXE`, which is unset on this machine. Every thotd-gated test ran and passed.

Real thotd functions (CLI on `game/thotd.exe`, outputs in the session scratchpad, not committed; the game file stays out of git):

- `0x0047694C`: exit 0; `sub_1007694C.ll` compiles with `zig cc -c -O2 -Wno-override-module`, exit 0.
- `0x00426E68`: exit 0; `sub_10026E68.ll` compiles, exit 0.
- Neither output contains `nsw`, `nuw` or `exact`.

Not re-run: the full 80-function sweep from plan 04-05. The `call cs:` refusals are now attribute-based (Zydis sets HAS_SEGMENT_CS on an explicit prefix); a unit row covers `2E 8B 00`.

## Task Commits

1. **Task 1: decoder exports** - `549a49e` (feat)
2. **Task 2: string instructions and corpus cases** - `85e9599` (feat)
3. **Task 3: refusal table** - `b8002b2` (feat). The first commit of this task was `31d5206`; its message said 39 rows, and I amended it to say 38. The tree is unchanged.
4. **Test assertion fix** - `416f2f0` (feat). A string test named the libc spellings in its assertion; it now checks the `@llvm.mem` prefix.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 1 - Bug] `retf` decodes as `ret` in Zydis**
- **Found during:** Task 3 probe
- **Issue:** `CB` (retf) decodes with mnemonic `ret` and no attribute. A mnemonic-only refusal would lift it as a near `ret`, which returns to the wrong stack depth.
- **Fix:** `refuse.check` reads the opcode byte (0xCA or 0xCB) and refuses with `far control transfer`.
- **Files:** `src/lift/refuse.zig`

**2. [Rule 1 - Bug] `F3 C3` carries no REP attribute**
- **Found during:** Task 3 probe
- **Issue:** Zydis sets no rep attribute on `repz ret`. A refusal that reads attributes alone would lower it as a plain `ret`.
- **Fix:** the rep check reads the F2 and F3 bytes in front of the opcode, as well as the attributes.
- **Files:** `src/lift/refuse.zig`

**3. [Rule 1 - Bug] Zydis reports string forms as ISA I386**
- **Found during:** Task 2 first corpus run (`rep_movsd_fwd` refused)
- **Fix:** `strings.hasIntegerIsa` accepts I386 and I86.
- **Files:** `src/lift/strings.zig`, `src/lift/x86.zig`

**4. [Rule 1 - Plan arithmetic] Corpus masks compared AF after and/or (8 cases)**
- **Found during:** Task 2 flag-agreement test
- **Fix:** the eight masks listed under "Decoder flag masks compared with the corpus". The native CPU matched both before and after.
- **Files:** `src/lift/corpus.zig`

**5. [Rule 2 - Test accuracy] The flag-agreement test first missed `set_0` and `set_1` writes**
- **Found during:** Task 2
- **Fix:** the test counts a flag as written when Zydis reports it modified, set to 0 or 1, or undefined. Without this, `or` and `and` showed CF and OF as unwritten.
- **Files:** `src/lift/corpus.zig`

### Plan-scope notes

- **`extra_slot0` 128 to 144.** The 11 string cases took the table to 128 cases. Case indices and slot layout for existing cases are unchanged.
- **`scanPrefixes` returns only `opsize16`.** The plan asked for prefix refusals to come from attributes, so the byte-level `problem` field is gone. Its test now pins the operand-size read only.
- **The `enter` and bare-mnemonic messages changed.** `enter` now reads `unsupported enter: Phase 4 has no use site`; an unknown mnemonic reads `... unsupported bt: not in the Phase 4 instruction set`. The existing `hlt` test pinned the old text and was updated.
- **A commit message is slightly wrong.** `85e9599` says the by-one-shift masks were corrected. They were exempted (listed above), not changed. The tree is right; the message overstates the change.
- **F2 on movs, stos and lods** repeats like F3 on the native CPU (`repne_movsb` agrees). The lift does the same. This was not in the plan and is recorded here.

## Issues Encountered

- **A stale CLI binary:** `zig build test` does not install `zig-out/bin/pe-recomp`. The thotd lifts ran only after `zig build -Doptimize=ReleaseSafe` had rebuilt the binary.
- **Zig name clash:** a module named `refuse` clashed with `Ctx.refuse` inside x86.zig and with `fn refuse` in emit.zig. x86.zig uses `refuse` at file scope with `not_in_set` bound outside the struct; emit.zig uses `refusal`.

## Open Issues (not fixed here)

1. **Diagnostics print the emitted VA** (plan 02 open item 1). Unchanged.
2. **`relocs.walkBlocks` OutOfMemory for a non-file-backed relocation directory** (plan 02 open item 2). Unchanged.
3. **Non-8 flag kinds trap** (`llvm.trap` in `emitEntryUnpack`). Unchanged; Phase 6.
4. **Import thunks are refused by name** (plan 05 open item 4). Unchanged; Phase 6.
5. **DF is not published through FK_EFLAGS** (plan 06 open item 5). Unchanged; Phase 6 must decide whether DF crosses the host boundary.
6. **Zydis data:** OF after by-one shifts and AF after SBB are reported undefined, though the SDM defines both. The corpus compares them against the native CPU. The decoder data could be reported upstream; the exemptions in `corpus.zig` are the place to remove them if it is fixed.

## Threat Flags

None beyond the plan's threat model. The refusal table covers T-04-17 (unknown and out-of-set forms are refused before any handler), and the attribute-based prefix checks cover T-04-18. es as flat memory depends on segment-register writes being refused (assumption A5); the table refuses them.

## Known Stubs

None.

## Self-Check: PASSED

- Commits exist and are ancestors of HEAD: `git rev-list --count b20434e..HEAD` = 4 (`549a49e`, `85e9599`, `b8002b2`, `416f2f0`).
- Files exist: `src/lift/strings.zig`, `src/lift/refuse.zig`.
- Final suite on a fresh cache with the thotd gate set: exit 0, 358 of 359 pass, one skipped (env-gated, named above).
