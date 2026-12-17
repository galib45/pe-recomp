---
phase: 04-integer-flag-and-control-flow-lifting
plan: 03
subsystem: lift
tags: [lift, recomp32, llvm-ir, eflags, alu, partial-registers, guest-memory, native-oracle, corpus]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "tracer, recomp32 profile, native i386 oracle and harness, corpus runner (plan 01); build-time rebase and manifest (plan 02)"
provides:
  - "src/lift/flags.zig: six entry-block i1 flag allocas, FK_EFLAGS unpack on entry, publish at every exit, 16 condition predicates in x86 order"
  - "src/lift/alu.zig: add adc sub sbb cmp neg inc dec and or xor test not, width-generic (8/16/32), with the defined-flag formulas"
  - "src/lift/x86.zig: mnemonic dispatcher; 8/16/32-bit register handles (ah..bh merge into the 32-bit alloca); guest memory as getelementptr i8 off %mem with a wrapping 32-bit effective address; mov, movzx, movsx, lea, xchg, push, pop, setcc, nop, ret"
  - "23 -> 47 corpus cases, each compared with the native i386 oracle under its defined-flag mask"
affects: [04-04 onward (control flow and calls publish and unpack flags through flags.zig and reuse the dispatcher), Phase 6 (flag kinds other than 8 are a recorded gap)]

# Actuals (chars/4 over the realized diff, fc5b502..HEAD, src and test only)
actuals:
  tokens: 18416
  tasks: 3
  commits: 4

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Eager flags as entry-block i1 allocas; unpacked from the FK_EFLAGS word on entry, packed and published at each exit"
    - "Every flag formula is an explicit LLVM operation or a with.overflow intrinsic; carry-in forms use the xor overflow rule"
    - "Operand handles: a register read and write at 8/16/32 bits, a guest pointer, or an immediate sign-extended from its encoded size"
    - "Refuse by name: unsupported prefixes (lock, rep, 0x67, segment overrides other than ds) and unlisted mnemonics print the VA and reason, and write nothing"
    - "Corpus masks live in the case table; the lifter never chooses what is compared"

key-files:
  created:
    - src/lift/flags.zig
    - src/lift/alu.zig
    - src/lift/x86.zig
  modified:
    - src/lift.zig
    - src/lift/ir.zig
    - src/lift/profile_recomp32.zig
    - src/lift/corpus.zig
    - src/main.zig

key-decisions:
  - "Flags are eager i1 allocas (research Pattern 3). Plan 09 records the hot-loop measurement that confirms this."
  - "Non-8 flag kinds trap at runtime (llvm.trap) rather than being read as EFLAGS. Phase 4 accepts only kind 8."
  - "The decoder sign-extends imm8 into the 64-bit imm field (measured: add eax, -1 gives size_bits 8, imm 0xffffffffffffffff). The lowering sign-extends from the encoded size anyway, so it does not depend on this."
  - "Segment overrides are detected by scanning the instruction's prefix bytes, not by a decoder field. The decoder does not export a memory segment, and the scan needs no shim change."
  - "Arithmetic and logic formulas are width-generic and emit none of nsw, nuw, exact, inbounds, nneg, disjoint or samesign (SC4 checked on every corpus module)."

patterns-established:
  - "Each corpus case is one instruction (or a short sequence) ending in ret; its mask says which EFLAGS bits the oracle compares"
  - "Publication point: every ret writes kind 8, the packed word (OR of six flags over the fixed 0x202, written as 514), 0 and CF"

patterns-required-by-later-plans:
  - "Plan 04-04+ calls publish and unpack through flags.emitPublish and flags.emitEntryUnpack; a call or tail call publishes at the same point as ret"
  - "Phase 6 must add the other FK kinds (FK_NONE, FK_CMP, FK_ADD, ...) before a lifted function can read flags left by a host that writes them"

requirements-completed: [LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "Eager flag model: six entry-block i1 allocas unpacked from the FK_EFLAGS word, packed and published at every ret, with the fixed 0x202 bit"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/flags.zig: flags entry unpack reads @g_flag_a, stores each flag bit, and traps any kind other than 8"
        status: pass
      - kind: unit
        ref: "src/lift/flags.zig: flags publish packs the six flags over the fixed 514 and stores kind 8"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig: lifted corpus output has no poison-generating keyword, and every ret publishes the flags"
        status: pass
    human_judgment: false
  - id: D2
    description: "The 16 condition predicates read the right flags and return the last defined temporary"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift/flags.zig: flags condition predicates cover all 16 codes in x86 order and read the right flags"
        status: pass
    human_judgment: false
  - id: D3
    description: "ALU group (add adc sub sbb cmp neg inc dec and or xor test not) matches the native CPU under each defined-flag mask"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: 47 cases, 12408 vectors, harness and native oracle agree (22 ALU cases)"
        status: pass
      - kind: unit
        ref: "src/lift/alu.zig: alu adc uses the xor overflow form and reads the carry-in before storing any flag"
        status: pass
    human_judgment: false
  - id: D4
    description: "Partial registers (al ah bh, ax, cx) and guest memory addressing (absolute, negative displacement) match the native CPU"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: mov_ah_imm8, mov_bh_cl, mov_ax_imm16, movzx_eax_byte_mem, movsx_eax_word_mem, lea_three_part, xchg_mem_edx"
        status: pass
    human_judgment: false
  - id: D5
    description: "Moves, sign and zero extension, lea, xchg, the stack and setcc match the native CPU; the push/pop round trip leaves esp unchanged"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: 47 cases, 12408 vectors, harness and native oracle agree; esp not balanced check (push and pop cases)"
        status: pass
    human_judgment: false
  - id: D6
    description: "Forms outside this plan are refused by name (VA and mnemonic, or a prefix reason), and no file is written"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift.zig: lift refuses an instruction outside the supported forms: names the VA and mnemonic, writes no file"
        status: pass
      - kind: unit
        ref: "src/lift/x86.zig: prefixes: 0x66 and ds are accepted; lock, rep, address size and other segments are refused"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 4
plan_head_before: fc5b5024c7edb1eb862e520150bb9b31079bf20b
plan_head_after: b68e252
status: complete
---

# Phase 4 Plan 03: Integer, flag and control-flow lifting (ALU, flags, moves, stack, setcc)

**The straight-line integer forms lift to recomp32 IR with eager i1 flags, and 47 synthetic cases match the native i386 CPU on 12,408 fixed-seed vectors under each instruction's defined-flag mask.**

## Performance

- **Tasks:** 3 of 3 complete
- **Production commits:** 4 (`c0d9321`, `bfc81b4`, `9b90fb1`, `b68e252`)
- **Duration:** not measured

## Accomplishments

- Flags are modelled as six entry-block `alloca i1` values. Entry unpacks the FK_EFLAGS word from `@g_flag_a`; every `ret` packs the six flags over the fixed bit and publishes kind 8, the word, 0 and CF.
- The ALU group lowers at 8, 16 and 32 bits. Carry-in forms (adc, sbb) use the xor-based overflow formula. Carry-free add and sub use `llvm.uadd`, `usub`, `sadd` and `ssub`. Parity is `ctpop` of the low byte.
- Partial registers are merged into the 32-bit alloca (`ah`, `bh` by shift and mask), with no sub-register allocas.
- Guest memory is `getelementptr i8` off the once-per-function `%mem`, with a 32-bit wrapping effective address zero-extended to i64 and no bounds attribute.
- The dispatcher covers `nop`, `ret`, `mov`, `movzx`, `movsx`, `lea`, `xchg`, `push`, `pop`, every `set*` alias, and the ALU mnemonics. Anything else, and any prefix the plan does not lower, is refused with `lift: 0x<VA>: unsupported <mnemonic>` and writes no file.
- The corpus grew from 1 to 47 cases. The defined-flag mask is set per case, and the runner compares harness output with the native oracle line by line.

## Mask table (per mnemonic, defined-flag masks in the corpus)

| Mnemonic | Mask | Notes |
|----------|------|-------|
| add, sub, adc, sbb, cmp, neg | 0x8D5 | CF, PF, AF, ZF, SF, OF |
| inc, dec | 0x8D5 | Plan said 0x8D4; see Deviations (CF is defined, so it stays compared) |
| and, or, xor, test | 0x8C5 | AF undefined on hardware, so it is left out |
| not, mov, movzx, movsx, lea, xchg, push, pop, nop, setcc, ret | 0x8D5 | Write no flag; the mask checks the pass-through of the input flags |

## Corpus

- **Cases:** 47 = 1 tracer (`mov_eax_imm32`) + 22 ALU + 24 moves, stack, lea, xchg, setcc and nop.
- **Vectors:** 47 x 264 = 12,408. Eight edge values on eax, then 256 seeded random vectors (seed 0x5EED0401).
- **Fixture:** `.text` at RVA 0x1000 plus a writable `.data` section at RVA 0x2000 (linked VA 0x00402000). Its bytes are a deterministic pattern written by the test. No game byte is in the repository.
- **Stack cases:** every case whose name contains `push` or `pop` must report `esp_delta` 0 on every vector. The runner checks this, not only the match.

## Flag kind gap (recorded; Phase 6 must close it)

Only kind 8 (FK_EFLAGS) is accepted. The entry block checks `@g_flag_k` and branches to an `llvm.trap` block for any other kind. A kind that is not EFLAGS must never be read as EFLAGS silently, so the check is loud. Phase 6 must add the remaining kinds (FK_NONE, FK_CMP, FK_ADD, FK_TEST, FK_BT, FK_FCOM, FK_INC, FK_DEC, the narrow shift in bits 8+) before a lifted function can run after a host that writes them. The harness always supplies kind 8.

## Immediates from the decoder

Measured in the decoder test `decoder sign-extends the imm8 of add eax, -1 (83 C0 FF) into the 64-bit imm field`: `size_bits` is 8 and `imm` is `0xffffffffffffffff`. The decoder already sign-extends. `immVal` also sign-extends from the encoded size, so the result is the same either way.

## Task Commits

1. **Task 1: eager i1 flag model, FK_EFLAGS entry unpack and exit publish** - `c0d9321` (feat)
2. **Task 2: ALU group, partial registers and memory operands, native-oracle corpus** - `bfc81b4` (feat). This commit also carries the dispatcher for moves, stack, lea, xchg and setcc, since the dispatcher is one module.
3. **Task 3: corpus for moves, stack, lea, xchg and setcc with a writable data section** - `9b90fb1` (feat)
4. **Decoder pin for add eax, -1** - `b68e252` (test)

## Files Created/Modified

- `src/lift/flags.zig` (created) - flag allocas, entry unpack with kind guard, publish, load/store, 16 condition predicates, 4 tests
- `src/lift/alu.zig` (created) - ALU lowering, width-generic, `emitDeclares`, 5 tests
- `src/lift/x86.zig` (created) - dispatcher, operand handles, effective address, moves, extension, lea, xchg, push, pop, setcc, ret, prefix scan, 5 tests
- `src/lift/ir.zig` (modified) - `Val` operand type (temporary or decimal constant), used by all three new files. Not in the plan's file list; it is the shared operand type.
- `src/lift/profile_recomp32.zig` (modified) - entry allocates flags, computes `%mem`, calls the unpack; exit publishes flags; declares `llvm.trap`
- `src/lift.zig` (modified) - instructions route through `x86.lowerInsn`; module declares the intrinsics; refusal test uses `hlt`
- `src/lift/corpus.zig` (modified) - 47 cases, masks, `.data` section, stack-balance check, poison-keyword and publish-count test
- `src/main.zig` (modified) - test imports for the new files

## Acceptance results (run in this session)

**Task 1** (`zig build test --cache-dir /tmp/claude-1000/cache-t1`)

```
$ zig build test ...                 -> exit 0
lift corpus: 264 vectors, harness and native oracle agree
$ <test binary>                      -> 243 passed; 8 skipped; 0 failed.
$ grep -c 'alloca i1' src/lift/flags.zig      -> 9   (>= 6)
$ grep -c 'g_flag_a' src/lift/flags.zig       -> 6   (>= 2)
```

**Task 2** (`zig build test --cache-dir /tmp/claude-1000/cache-t2b`)

```
lift corpus: 23 cases, 6072 vectors, harness and native oracle agree
$ <test binary>                      -> 253 passed; 8 skipped; 0 failed.
$ grep -c 'llvm.uadd.with.overflow' src/lift/alu.zig   -> 2   (>= 1)
$ grep -c 'llvm.usub.with.overflow' src/lift/alu.zig   -> 1   (>= 1)
$ grep -c 'ctpop' src/lift/alu.zig                     -> 6   (>= 1)
$ grep -c 'getelementptr i8' src/lift/x86.zig          -> 1   (>= 1)
$ grep -v '^ *;' src/lift/x86.zig src/lift/alu.zig src/lift/flags.zig | grep -c 'inbounds'   -> 0
```

**Task 3** (`zig build test --cache-dir /tmp/claude-1000/cache-t3c`)

```
lift corpus: 47 cases, 12408 vectors, harness and native oracle agree
$ grep -c 'movsx' src/lift/x86.zig                     -> 2   (>= 1)
$ grep -c 'setcc\|cond(' src/lift/x86.zig              -> 13  (>= 1)
$ <test binary>                      -> 253 passed; 8 skipped; 0 failed.
```

The push/pop round trip reports `esp_delta` 0 on every vector. The runner checks this on every push and pop case, and no case failed.

**Mutation check (the comparison can fail).** `movsx` was temporarily forced to `zext` in `x86.zig`. The corpus failed:

```
lift corpus: MISMATCH case movsx_ecx_byte_mem vector 0
  harness: 0 241 0 0 0 0 0 0 0
  oracle:  0 4294967281 0 0 0 0 0 0 0
```

The line was restored, and `git diff` then showed no change to `x86.zig` from the committed version.

**Final tree (fresh cache `/tmp/claude-1000/cache-final-043b`)**

```
$ zig build                                  -> exit 0
$ zig build test --cache-dir <fresh>         -> exit 0
lift corpus: 47 cases, 12408 vectors, harness and native oracle agree
$ <test binary>                              -> 254 passed; 8 skipped; 0 failed.
$ git ls-files | grep -E '\.(exe|ll)$' | wc -l   -> 0
```

The 8 skipped tests are the existing game-gated tests (`PE_RECOMP_GAME` unset). `zig build test` prints `failed command:` lines after the stderr of the corpus and Zydis-divergence tests. The exit code is 0, as in the 04-01 and 04-02 baselines.

## Decisions Made

- **Flag kind guard is a runtime trap.** The plan said to emit nothing for other kinds. A silent no-op would let a Phase 6 kind be read as EFLAGS, so the entry branches to `llvm.trap` instead. This is a loud failure, and the flags are still unpacked unconditionally from the word before the branch.
- **inc and dec keep CF in the mask.** Hardware leaves CF unchanged, and that is defined behaviour, so the check compares it. The plan's 0x8D4 would drop the one check that catches a wrong CF write.
- **Segment overrides are read from the prefix bytes.** The decoder shim does not export a memory segment. The scan refuses `fs`, `gs`, `es`, `cs` and `ss` by name, and accepts `ds` (0x3E) because it is the flat default. No shim change, so the 848-byte `pe_insn` layout is unchanged.
- **16-bit push, pop, lea and ret imm16 are refused by name.** The plan scopes stack and lea to 32-bit operands. The 16-bit forms are a later plan.
- **The refusal test uses `hlt` instead of `nop`.** The plan requires `nop` to lift, so the old refusal example no longer refuses. `hlt` is a privileged form that stays refused.
- **The corpus runner prints the case count** as well as the vector count, so the report names what ran.

## Deviations from Plan

**Total deviations:** 3 auto-fixed, plus interpretation choices above. **Impact:** each is either a stronger check than the plan's literal wording or a required consequence of a plan requirement; no production behaviour the plan specifies is weakened.

### Auto-fixed or interpreted

**1. [Rule 1 - Plan error] inc and dec mask 0x8D4 changed to 0x8D5**
- **Found during:** Task 2 mask selection
- **Issue:** The plan's 0x8D4 drops CF, but inc and dec leave CF unchanged, which is defined behaviour. Dropping it removes the only check of CF preservation.
- **Fix:** Use 0x8D5 for inc and dec. CF is compared, and the lifter preserves it (the lowering does not store CF for inc or dec).
- **Files:** `src/lift/corpus.zig`
- **Commit:** `bfc81b4`

**2. [Rule 2 - Missing critical behaviour] Non-8 flag kinds trap instead of being ignored**
- **Found during:** Task 1
- **Issue:** The plan says "emit nothing" for other kinds, and the flags are then undefined, which is a silent acceptance.
- **Fix:** A runtime kind check branches to `llvm.trap`. Phase 4 accepts only kind 8, and the gap is recorded above.
- **Files:** `src/lift/flags.zig`, `src/lift/profile_recomp32.zig`
- **Commit:** `c0d9321`

**3. [Rule 3 - Blocking] The refusal test's example mnemonic now lowers**
- **Found during:** Task 2
- **Issue:** `nop` is in the plan's required set, so the plan-01 refusal test (which used `nop`) cannot pass.
- **Fix:** The test refuses `hlt` (F4), and the expected message is updated.
- **Files:** `src/lift.zig`
- **Commit:** `bfc81b4`

### Plan-scope notes (not deviations, recorded for the reader)

- `src/lift/ir.zig` gained the shared `Val` operand type. It is not in the plan's file list.
- The plan's Task 3 lowering landed in the Task 2 commit, because the dispatcher is one module. Task 3's commit adds the 24 corpus cases and the `.data` section, and the push/pop stack check.
- The push/pop `esp_delta` check and the poison-keyword scan are corpus-test additions the plan asked for in prose.

## Issues Encountered

- A `**` array repeat in a test did not compile in Zig 0.17 (`binary operator '*' has whitespace on one side`). Replaced with `@splat`, as plan 02 did.
- The first mutation attempt removed the only use of the `signed` parameter, so the build failed instead of the corpus. Re-run with the parameter still used.

## Known Stubs

None. Every instruction in the dispatcher lowers to working IR; the flag-kind gap is a refusal (trap), not a stub.

## Open Issues (not fixed here)

1. **Diagnostics use the emitted VA** (plan 02, open item 1). Unchanged. A refusal for a function at the default base prints the rebased VA.
2. **`relocs.walkBlocks` reports OutOfMemory for a non-file-backed relocation directory** (plan 02, open item 2). Unchanged; outside this plan's file list.
3. **Not covered by this plan:** control flow (jcc, jmp, call, loops), shifts and rotates, mul and div, string ops, and the 16-bit stack forms. These are later Phase 4 plans.
4. **`STATE.md` is 124 lines**, over the 100-line guidance. Left as the workflow maintains it; not reduced here.

## Threat Flags

None beyond the plan's threat model. Guest-memory accesses use the wrapping 32-bit effective address zero-extended to i64 (T-04-09), and every flag formula is checked against the native CPU (T-04-08).

## Self-Check: PASSED

- Created files exist on disk: `src/lift/flags.zig`, `src/lift/alu.zig`, `src/lift/x86.zig` (checked with `[ -f ]`), and this summary.
- Production commits are ancestors of HEAD: `c0d9321`, `bfc81b4`, `9b90fb1`, `b68e252` (checked with `git merge-base --is-ancestor`).
