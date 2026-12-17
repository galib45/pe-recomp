---
phase: 04-integer-flag-and-control-flow-lifting
plan: 01
subsystem: lift
tags: [lift, recomp32, llvm-ir, zig-cc, native-oracle, seccomp, harness]

# Dependency graph
requires:
  - phase: 03-function-discovery
    provides: PE32 layout and section mapping, the Zydis decoder (decodeOne), the protection gate
provides:
  - "lift --function <VA>: writes sub_<VA>.ll for a straight-line `mov r32, imm32` ... `ret` function in the recomp32 profile"
  - "deterministic textual .ll writer (no target triple or datalayout line; sanitised comments)"
  - "recomp32 output profile: externs, function header, entry and exit contract"
  - "native i386 oracle (seccomp strict) and recomp32 C harness"
  - "lift corpus test: harness output equals the native oracle on 264 vectors"
affects: [04-02 (adds --base and the rebase), 04-03 (flag publication and the x86 dispatcher), all later Phase 4 plans]

# Actuals (chars/4 over the realized diff, 0a82556..HEAD)
actuals:
  tokens: 15097
  tasks: 2
  commits: 2

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Emit the whole module in memory, then write sub_<VA>.ll.tmp and rename; a refused lift leaves no file"
    - "Native i386 oracle is the reference; expected values are never hand-written"
    - "emitModule takes several function VAs, so the CLI and the corpus share one emitter"

key-files:
  created:
    - src/lift.zig
    - src/lift/ir.zig
    - src/lift/profile_recomp32.zig
    - src/lift/corpus.zig
    - test/lift/harness.c
    - test/lift/oracle32.c
  modified:
    - src/main.zig

key-decisions:
  - "Eager per-register stores for the tracer; flags are not published yet (mask 0). Plan 03 adds flag publication."
  - "ret lowering pops the return address (esp = esp + 4), matching native ret. The harness and the oracle report the same esp_delta only with this pop."
  - "The output folder may not be the input file's folder or inside it (T-04-02); this also refuses the default src/recomp/gen when the executable sits in the repo root."
  - "Symbol and file names use upper-case hex (sub_0047694C, as thotd); CLI messages use lower-case hex (as disasm)."
  - "The oracle runs under SECCOMP_MODE_STRICT and is built with zig cc -target x86-linux-musl -static -O1. Reads all input before the sandbox."

patterns-established:
  - "Vector line: <hexVA> <mask> <eflags_in> <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp>, hex without leading zeros"
  - "Result line: <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp> <esp_delta> <eflags_out_masked>; registers unsigned decimal, esp_delta signed decimal (esp after call minus esp before call), eflags_out_masked = eflags_out & mask in decimal"
  - "Corpus vectors: 8 edge vectors then 256 from std.Random seed 0x5EED0401, eflags = (random & 0x8D5) | 0x202"

requirements-completed: [LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "lift --function writes a deterministic, zig cc-compilable sub_00401000.ll for mov r32, imm32 + ret, with no target triple line; any other instruction exits 1 naming VA and mnemonic and writes nothing"
    requirement: "LIFT-01"
    verification:
      - kind: unit
        ref: "src/lift.zig: test lift tracer: mov imm32 then ret writes a deterministic sub_00401000.ll that zig cc accepts"
        status: pass
      - kind: unit
        ref: "src/lift.zig: test lift refuses an instruction outside the tracer shapes"
        status: pass
    human_judgment: false
  - id: D2
    description: "The recomp32 harness and the native i386 oracle agree on 264 vectors for the tracer case"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig: test lift corpus: mov_eax_imm32 matches native oracle"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
---

# Phase 4 Plan 01: End-to-end tracer for `lift --function` (mov r32, imm32; ret)

**A user-supplied PE32 function of `mov r32, imm32; ret` lifts to a deterministic recomp32 `.ll` that `zig cc -c -O2` compiles, and the lifted code matches the native i386 CPU on 264 fixed-seed vectors.**

## Performance

- **Tasks:** 2 of 2 complete
- **Task commits:** 2 (`2ba9a0e`, `50cdc9e`)
- **Duration:** not measured

## Accomplishments

- `pe-recomp lift <exe> --function <hexVA> [--out <dir>]` is wired into the command table; it refuses an unsupported instruction with `lift: 0x<VA>: unsupported <mnemonic>` and writes no file.
- `src/lift/ir.zig` is the textual `.ll` writer: named temporaries from a per-function counter, sanitised comments, and no `target triple` or `target datalayout` line.
- `src/lift/profile_recomp32.zig` holds the recomp32 interface as text: the register and host externals, `define void @sub_<VA8>()`, the entry block (allocas in the entry block, loads, branch to the start block), and the exit block (stores back, `ret void`).
- `test/lift/harness.c` is the recomp32 host: 4 GiB `MAP_NORESERVE` reservation (refuses to start if it cannot reserve), PE section loader at the linked base, dispatch by VA, one result line per vector.
- `test/lift/oracle32.c` runs the original bytes on the real CPU under `SECCOMP_MODE_STRICT`. All input is read before the sandbox. An `stc`/`clc` selftest checks the EFLAGS capture before it.
- `src/lift/corpus.zig` builds the fixture PE, lifts every case into one module, generates `dispatch.c` and the seeded vectors, compiles with `zig cc`, runs the selftest, and compares harness and oracle output line by line.

## Vector line format (shared with every later plan)

Input, one vector per line on stdin: `<hexVA> <mask> <eflags_in> <eax> <ecx> <edx> <ebx> <esi> <edi> <ebp>`, all hex without leading zeros.

Output, one result line per vector: `<eax> <ecx> <edx> <ebx> <esi> <edi> <ebp> <esp_delta> <eflags_out_masked>`. Registers are unsigned decimal. `esp_delta` is signed decimal: esp after the call minus esp before the call. `eflags_out_masked` is `eflags_out & mask` in decimal.

## Flag gap (closed in plan 03)

The tracer publishes no flags. The harness still supplies `eflags_in` and reads back `g_flag_a & mask`. The tracer case uses mask 0, so flags are never compared yet. Plan 03 adds publication and turns on a non-zero mask.

## Task Commits

1. **Task 1: tracer through the recomp32 profile** - `2ba9a0e` (feat)
2. **Task 2: native-oracle harness and the corpus runner** - `50cdc9e` (feat)

## Files Created/Modified

- `src/lift.zig` - lift CLI handler, argument parsing, identify/layout/protection gate, output-folder containment check, `emitModule`, single-block decoder and emitter, atomic write, tests
- `src/lift/ir.zig` - `.ll` writer, `va8`, tests
- `src/lift/profile_recomp32.zig` - recomp32 externs, header, entry, exit, footer, block label, tests
- `src/lift/corpus.zig` - case table, fixture builder, vector generator, dispatch writer, corpus runner, tests
- `test/lift/harness.c` - recomp32 test host (C11)
- `test/lift/oracle32.c` - native i386 oracle (x86-linux-musl, seccomp strict)
- `src/main.zig` - `lift` entry gets a handler; usage line updated; test block imports

## Acceptance results (run in this session)

**Task 1**

```
$ zig build                      -> exit 0
$ ./zig-out/bin/pe-recomp lift
lift: missing executable path; usage: pe-recomp lift <exe> --function <hexVA> [--base <hexVA>] [--config <file>] [--out <dir>]
lift_noargs_exit=2
$ test -d src/lift               -> src/lift present
$ grep -c '\.name = "lift", \.handler = null' src/main.zig   -> 0   (HEAD: 1)
$ zig build test                 -> exit 0
```

Tracer test passes (fixture `.text` at RVA 0x1000, bytes `B8 78 56 34 12 C3` at VA 0x00401000): exit 0, `define void @sub_00401000() {` present, no `target` line, second run byte-identical, and `zig cc -c -O2 -Wno-override-module` exits 0 on the output. The refusal test (`B8 00 00 00 00 90 C3`) exits 1 with `lift: 0x00401005: unsupported nop` and no `.ll` file.

**Task 2**

```
$ test -f test/lift/harness.c && test -f test/lift/oracle32.c   -> both present
$ grep -c 'SECCOMP_MODE_STRICT' test/lift/oracle32.c            -> 4
$ grep -c 'MAP_NORESERVE' test/lift/harness.c                   -> 2
$ zig cc -target x86-linux-musl -static -O1 -Wall -Wextra test/lift/oracle32.c -o <scratch>/oracle32
$ <scratch>/oracle32 --selftest; echo $?                        -> exit 0   (stc -> CF=1, clc -> CF=0)
$ zig build test  (corpus test output)
lift corpus: zig 0.17.1
lift corpus: 264 vectors, harness and native oracle agree
```

Mutation check (the comparison can fail): changing the `ret` pop to `add i32 %t, 0` makes the corpus fail with
```
lift corpus: MISMATCH case mov_eax_imm32 vector 0
  harness: 305419896 0 0 0 0 0 0 -4 0
  oracle:  305419896 0 0 0 0 0 0 0 0
```
The file was restored and the corpus passes again.

**End-to-end through the installed binary** (a hand-assembled 1536-byte PE32 in the scratchpad, input in its own folder):

```
$ ./zig-out/bin/pe-recomp lift <scratch>/in/fixture.exe --function 0x00401000 --out <scratch>/out
lift: wrote <scratch>/out/sub_00401000.ll          -> exit 0
$ zig cc -c -O2 -Wno-override-module sub_00401000.ll -o sub_00401000.o   -> exit 0
$ objdump -d sub_00401000.o: ... addl $0x4,(%rax); ret   (the esp pop reaches the object)
$ lift on a nop variant: lift: 0x00401005: unsupported nop        -> exit 1, no file
$ lift ... --bogus                                               -> exit 2
$ lift ... --base 0x10000000                                     -> lift: --base is not implemented yet, exit 3
```

**Full suite (final tree)**

```
$ zig build                 -> exit 0
$ zig build test            -> exit 0
test binary: 213 passed; 8 skipped; 0 failed.
```

The 8 skipped tests are the existing game-gated tests (`PE_RECOMP_GAME` unset, no `-Dgame`). `zig build test` prints a `failed command:` line after the corpus test's stderr. The exit code is 0; the line is how the build reports a run step that wrote to stderr.

**Grep checks**

- Target-triple lines in the emitted `.ll`: 0. `nsw`/`nuw` in the emitted `.ll`: 0 (SC4 for this tracer).

## Decisions Made

- **Tracer shape:** the lifter accepts a run of `mov r32, imm32` followed by `ret`, not exactly one `mov`. The plan's wording "exactly two shapes" could be read either way. The loop form is the natural reading, and the refusal test exercises a non-mov instruction in the same position either way.
- **`ret` pops the return address.** This was a correctness fix found during design (see Deviations).
- **Harness `esp_delta`** is computed against `STACK_TOP` (0x70000000): the harness sets esp to `STACK_TOP-4` with RETADDR written there, so a balanced return gives 0, as the native oracle does.
- **`--base` and `--config`** are listed in the usage line as the plan requires, but refuse with exit 3 (`not implemented yet`), matching the reserved-command convention. `--base` is plan 02's work.
- **Output directory:** the containment check resolves both paths and refuses an `--out` equal to, or inside, the input file's folder. Because the check covers subfolders too, the default `src/recomp/gen` is refused when the input sits in the repo root. Put the input in its own folder.

## Deviations from Plan

**Total deviations:** 1 auto-fixed (Rule 1), plus the interpretation choices above. **Impact:** the corpus test would not have passed without the fix; it caught the gap as predicted in the mutation run.

### Auto-fixed Issues

**1. [Rule 1 - Bug] The tracer's `ret` did not pop the return address**
- **Found during:** Task 2 design (harness-to-oracle comparison of `esp_delta`); confirmed by the mutation run
- **Issue:** The `ret` lowering stored registers and wrote `ret void` without `esp = esp + 4`. The harness reported `esp_delta = -4` against the native oracle's `0`.
- **Fix:** `src/lift.zig` `emitFunction`: the `ret` branch loads `%r_esp`, adds 4 (plain `add`, no wrap flags), stores it back, then calls `emitExit`.
- **Files modified:** `src/lift.zig`
- **Verification:** corpus test passes (264 vectors agree); the mutation run with the pop removed fails on `esp_delta`.
- **Commit:** `50cdc9e`

No other deviations. The plan's Task 1 and Task 2 actions were implemented as written, apart from the two interpretation choices listed under Decisions Made.

## Issues Encountered

- The first CLI check in this session used a stale `zig-out/bin/pe-recomp`. `zig build test` does not refresh the installed binary, so the CLI output showed no `esp` pop. Rebuilt with `zig build`, then confirmed the pop is present. No code change was needed.
- Zig 0.17's test binary aborts when it receives arguments (for example `--test-filter`), so the verification uses the default run plus `strings` on the binary to confirm the new tests are compiled in.

## Known Stubs

None. The lift emits real code for the tracer shape; the flags are not published (documented gap above, not a stub in the emitted code).

## Threat Flags

None beyond the plan's threat model. The oracle runs untrusted game bytes natively, under seccomp strict mode, and only in tests (T-04-03). The output containment check and the atomic write cover T-04-02. The emitter writes only numbers and fixed tokens (T-04-01).

## Self-Check: PASSED

All six created source and test files exist on disk, and both task commits (`2ba9a0e`, `50cdc9e`) are ancestors of HEAD.
