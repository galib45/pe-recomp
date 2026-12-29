# Roadmap: pe-recomp

## Overview

pe-recomp is a toolkit that turns a user-supplied, already-extracted 32-bit Windows game folder into a native Linux build. Milestone 1 walks the Linux path in vertical slices: input and build skeleton, PE parsing and decoding, function discovery, lifting to LLVM IR (integer, then x87), then an early whole-program integration with thotd-recomp's existing pcrecomp-style host so real use decides what the toolkit needs next, followed by proof by a per-function oracle, Win32 shims, pluggable calling conventions and SEH frames, a deterministic split build with a coverage report, and then `pert`, the reusable runtime library that game projects link (its POSIX backend serves Linux and later Android). The toolkit and `pert` stay game-neutral: compiler-specific conventions are configuration data, and features such as fullscreen toggles, mouse grab, light guns and settings persistence belong to each game project, which builds them on `pert`'s replaceable backends. Windows and Android targets, 64-bit input, and game-specific distribution and patches are out of scope for this roadmap.

## Phases

**Phase Numbering:**
- Integer phases (1, 2, 3): Planned milestone work
- Decimal phases (2.1, 2.2): Urgent insertions (marked with INSERTED)

- [x] **Phase 1: Toolkit skeleton and game input** - One command builds the toolkit and loads a user's extracted game folder and config
- [x] **Phase 2: PE parsing and instruction decoding** - User inspects a game's PE structure and sees its 32-bit x86 instructions decoded
- [x] **Phase 3: Function discovery and indirect sites** - User sees every function found and every indirect site resolved or reported
- [x] **Phase 4: Integer, flag and control-flow lifting** - User lifts a leaf function to `.ll` and runs it natively, through an output ABI profile (first: pcrecomp's recomp32 host interface)
- [ ] **Phase 5: x87 floating-point lifting** - x87 instructions lift and follow a written precision policy
- [ ] **Phase 6: Whole-program lift into a pcrecomp-style host (thotd-recomp integration)** - thotd-recomp builds and runs on pe-recomp's output; generic fixes go into pe-recomp, game-specific ones stay outside
- [ ] **Phase 7: Per-function oracle** - User checks any lifted function against the original code under Unicorn
- [ ] **Phase 8: Win32 import shims and logging stubs** - Lifted code calls Win32 imports through generated shims; unimplemented imports are logged by name
- [ ] **Phase 9: Calling conventions and SEH frames** - Calling conventions are pluggable data; guest calls, host callbacks and SEH frames behave as the original expects
- [ ] **Phase 10: Deterministic split build and coverage report** - One command builds a split, byte-identical, -O2 Linux executable with a coverage report
- [ ] **Phase 11: pert runtime (POSIX backend)** - Game projects link `pert`: Win32 runtime core plus default, replaceable video, audio, input and config backends

## Phase Details

### Phase 1: Toolkit skeleton and game input
**Goal**: A user can build the toolkit with one command from a clean checkout and point it at their own game executable and per-game config.
**Mode:** mvp
**Depends on**: Nothing (first phase)
**Requirements**: BLD-03, INPUT-01, INPUT-02
**Success Criteria** (what must be TRUE):
  1. From a clean checkout, one documented command builds the toolkit and the tool reports the zig version it used (no pin)
  2. User runs `inspect` on a game executable and the tool reads its headers and lists the data files in its folder; an input that is not a 32-bit PE executable (including a folder) is rejected with a clear message
  3. The per-game config (entry points, seeds, skip list, stub list) is read as data only; an invalid config is reported by file and key, and nothing from it is executed
  4. Running the tool on a game folder leaves no game bytes in the repository (`git status` is clean; game-derived output directories are gitignored)
**Plans**: 4 plans
**UI hint**: no

### Phase 2: PE parsing and instruction decoding
**Goal**: A user can inspect a game's PE structure and see its code decoded as 32-bit x86, including x87 and SSE.
**Mode:** mvp
**Depends on**: Phase 1
**Requirements**: PE-01, PE-02, DEC-01
**Success Criteria** (what must be TRUE):
  1. `inspect` lists headers, sections (with the SizeOfRawData fallback for Watcom sections), imports including delay-load imports, and relocations for the game executable
  2. A packed or DRM-protected executable stops the tool with a message naming the detected protection; no lifting is attempted
  3. User disassembles a function at a given address in 32-bit mode; x87 and SSE forms decode, and an undecodable opcode is reported with its address rather than skipped
  4. The decoded output over the decoded range matches the Capstone 5.0.9 test oracle (Capstone is a test-only dependency, never linked into the tool)
  5. `inspect --histogram` prints an instruction histogram for the game's code, showing the counts of x87 and SSE forms
**Plans**: 6 plans
- [x] 02-01-PLAN.md
- [x] 02-02-PLAN.md
- [x] 02-03-PLAN.md
- [x] 02-04-PLAN.md
- [x] 02-05-PLAN.md
- [x] 02-06-PLAN.md

**UI hint**: no

Spike (first plan task): **COMPLETE** - Zydis 4.1.1 + Zycore decoding of thotd entry point 0x0057abf2 (12 instructions, 61 bytes).
Plan 1 (02-01-PLAN.md): Vendored Zydis/Zycore, disasm command, PE layout extensions, 13-input decode table.
Plan 5 (02-05-PLAN.md): `inspect --histogram` linear sweep over executable sections (labelled includes-data), group counts and top mnemonics, one-byte resync on undecodable bytes. thotd BEGTEXT measured: instructions=565351, undecodable=1165, x87=113507, SSE=65, SSE2=0, integer=374479, control=53615, other=23685. SSE counts the SSE3/SSSE3/SSE4 family per Open Question 4 (65 vs stale research 60/23690; 5 SSE3 fisttp forms move from other to SSE). Open Question 4 resolved in code: SSE2MMX in SSE2, MMX in other.
Decision recorded in this phase: self-modifying-code policy (unsupported unless listed and tested), detected in PE-02 checks.

### Phase 3: Function discovery and indirect sites
**Goal**: A user can see every function the tool found and every indirect call or jump, either resolved to targets or listed as unresolved.
**Mode:** mvp
**Depends on**: Phase 2
**Requirements**: ANL-01, ANL-02
**Success Criteria** (what must be TRUE):
  1. `analyze` lists functions found from entry points, the seed file, call targets and HIGHLOW relocations into `.text`, with a total count
  2. Data inside `.text` (jump tables and constant pools found from relocation runs) is not decoded as code, and each recovered jump table is reported with its entry count
  3. Every indirect call and jump site is listed as either resolved (with its target count) or unresolved (with its address); none is dropped silently
  4. For each function, the analysis reports the calling convention inferred from the game's own call sites, confirming the Watcom register convention before the ABI model is fixed
**Plans**: 6 plans (03-01 through 03-06)
- [x] 03-01: Function discovery tracer from entry point and direct calls (decoder operand export, analyze command)
- [x] 03-02: Relocation-marked data pointers and config seeds (highlowSites, data_ptr, --config)
- [x] 03-03: Jump tables, excluded bytes and data constants (table runs, exclusion map, bounded fixpoint)
- [x] 03-04: Indirect site classification, table-form resolution, thunk scan (resolved/unresolved sites, import slots, thunks)
- [x] 03-05: Literal D-03 tail-call marking and unreached_code_bytes
- [x] 03-06: Final output order, function size, CC evidence, thotd pins (9-step output, block ownership, CC evidence, env-gated pins)
**UI hint**: no

### Phase 4: Integer, flag and control-flow lifting
**Goal**: A user can lift a real leaf function to textual LLVM IR and run it natively, with the image rebased at build time so every absolute address in the lifted code is valid for the chosen base.
**Mode:** mvp
**Depends on**: Phase 3
**Requirements**: LIFT-01, RT-01
**Success Criteria** (what must be TRUE):
  1. `lift --function <addr>` writes a `.ll` file covering integer, flag and control-flow instructions, with no `target triple` line
  2. The lifted `.ll` compiles with `zig cc -c -O2` and the resulting program prints the same result for a chosen leaf function as the original's known output
  3. The build rebases the image by applying each `.reloc` HIGHLOW fixup to the bytes and records the linked ImageBase in the manifest; the same leaf function gives the same output when lifted and run at the chosen base and at a second base (shifted-base test), so a missed fixup shows up as a diff
  4. A grep test over the lifted output finds no `nsw` or `nuw` flags on guest arithmetic, and the test passes in the repo's test run
  5. The IR is emitted through an output ABI profile. The first profile is pcrecomp's recomp32 host interface (`void sub_XXXXXXXX(void)`, global registers `g_eax`..`g_ebp`, guest addresses as `va + g_mem_base`), used at the image's own base, so lifted functions link into an existing pcrecomp-style host such as thotd-recomp's
**Plans**: 9/9 plans executed
- [x] 04-01-PLAN.md — tracer: one leaf lifted end to end, native oracle harness
- [x] 04-02-PLAN.md — build-time rebase (RT-01), `[image] base`, manifest
- [x] 04-03-PLAN.md — eager flag model, ALU, moves, stack, lea, xchg, setcc
- [x] 04-04-PLAN.md — per-function CFG, jumps, tail calls, ret, loop family
- [x] 04-05-PLAN.md — calls, indirect transfers, table switch, back-edge yield
- [x] 04-06-PLAN.md — shifts, rotates, mul/div with trap, flag and frame operations
- [x] 04-07-PLAN.md — decoder export, string operations, refusal table
- [x] 04-08-PLAN.md — determinism, thotd leaf functions, shifted-base with negative control
- [x] 04-09-PLAN.md — interop check, flag-cost measurement, close-out
**UI hint**: no

Spike (first plan task): `zig cc -c -O2` on real lifter output (not only a trivial `.ll`), with the final flags.
Decisions recorded in this phase: guest memory placement (RT-01: build-time rebase from the `.reloc` table; fixed image-base mapping is opt-in and is what the recomp32 profile uses for thotd-recomp); `zig cc` as the only codegen compiler; eager vs lazy flags, decided by measuring the first hot loop.

### Phase 5: x87 floating-point lifting
**Goal**: x87 instructions lift to LLVM IR and produce results that follow a written precision policy.
**Mode:** mvp
**Depends on**: Phase 4
**Requirements**: LIFT-02
**Success Criteria** (what must be TRUE):
  1. The x87 precision policy (64-bit doubles with stated drift, `long double`, or software 80-bit) is written in the repo before the first x87 function is lifted, and the lifted code follows it
  2. Lifted x87 test functions honour the guest control word: `fldcw` rounding and truncation give the expected results
  3. `fcom`-family compares set the FPU status bits so the following integer branches take the same path as the original
  4. Out-of-range float-to-integer conversions yield the x86 integer-indefinite value (`0x80000000`), and the x87 test corpus gives its known outputs (the per-function oracle re-checks it in Phase 7)
**Plans**: TBD
**UI hint**: no

Decision recorded in this phase: x87 precision policy (before the first x87 lift). The recomp32 profile keeps the host's x87 state (`g_st[8]` doubles, `g_fp_top`, `g_fpu_cw`), so its policy is 64-bit doubles. Use `-ffp-contract=off` for codegen.

### Phase 6: Whole-program lift into a pcrecomp-style host (thotd-recomp integration)
**Goal**: pe-recomp lifts a whole game executable and the game project builds and runs it in place of its old lifter's output, so real use drives what goes into the toolkit next.
**Mode:** mvp
**Depends on**: Phase 4 (reordered 2026-12-17: integration runs right after the integer lifter; Phase 5 x87 is pulled in only if a thotd path needs it)
**Requirements**: INT-01
**Success Criteria** (what must be TRUE):
  1. One command lifts every function `analyze` finds to `.ll` units under the recomp32 profile, with a `recomp_dispatch_table` (`{va, sub_XXXXXXXX}`) and `recomp_entry_va`, and unknown instructions lifted as a logged trap rather than skipped
  2. thotd-recomp builds against these units in place of `src/recomp/gen` with no change to its host code beyond the build wiring, and the game reaches its title screen on Linux
  3. Every difference from the old Python-lifted build found while getting there is recorded as either a pe-recomp change (generic: needs only the PE, the x86 code or Win32 semantics) or a thotd-recomp change (game-specific), and the generic ones are made in pe-recomp
  4. Indirect calls and jumps that miss the dispatch table at run time are logged with their target VA, so missed functions (for example the unresolved jump tables or raw `E8`/`E9` targets left out by Phase 3) show up as data, not guesses
**Plans**: TBD
**UI hint**: no

Game-specific pieces stay in thotd-recomp: the CD-check patch, Watcom setjmp/longjmp handling, the renderer-writer redirects and its SDL host. Comparison baseline: the existing thotd-recomp build (frame dumps, `--calltrace`).

### Phase 7: Per-function oracle
**Goal**: A user can check any lifted function against the original code on random and edge-case inputs and see pass or fail.
**Mode:** mvp
**Depends on**: Phase 4
**Requirements**: VER-01
**Success Criteria** (what must be TRUE):
  1. `verify --function <addr>` runs the original code and the lifted function in Unicorn on the same inputs and reports pass or fail
  2. The comparison covers registers, flags and written memory; a failure prints the first differing input and field
  3. Inputs include random values and per-instruction edge cases (zero divisor, `INT_MIN / -1`, shift counts of 0 and 32 or more, flag-preserving zero shifts)
  4. With a fixed seed, the same command gives the same result on every run
**Plans**: TBD
**UI hint**: no

### Phase 8: Win32 import shims and logging stubs
**Goal**: The lifted program calls Win32 imports through generated shims, and an unimplemented import is stubbed and logged by name.
**Mode:** mvp
**Depends on**: Phase 4
**Requirements**: RT-02
**Success Criteria** (what must be TRUE):
  1. The shim table is generated from the import table (including delay-load imports); each import call site dispatches to its shim
  2. Calling an unimplemented import prints a log line with its DLL and function name, purges its stdcall arguments and returns, and the program continues
  3. Running the lifted entry point prints the name of the first import it reaches
  4. The IAT is treated as writable data, so an import address read at run time resolves to the same shim as a direct call
**Plans**: TBD
**UI hint**: no

### Phase 9: Calling conventions and SEH frames
**Goal**: The lifter follows whichever calling convention each function uses, chosen from configuration or analysis evidence rather than hard-coded, and guest calls, host callbacks and SEH frames behave as the original expects.
**Mode:** mvp
**Depends on**: Phase 8
**Requirements**: LIFT-03
**Success Criteria** (what must be TRUE):
  1. A calling convention is a data description (argument registers, return registers, callee-saved registers, stack cleanup); the toolkit ships cdecl, stdcall, fastcall, thiscall and Watcom register (`__watcall`), and a game project adds or selects one per game or per function in its config without changing the toolkit
  2. Calls with several register arguments pass and return values as in the original, and the per-function oracle passes on test functions under at least two conventions (stdcall and `__watcall`)
  3. A host callback (for example a timer or window procedure) enters guest code through the dispatch table with its real argument layout and gets back `ebx`, `esi`, `edi` and `ebp` unchanged
  4. A guest function that installs an SEH frame, raises an exception and catches it runs its handler and continues as the original does
  5. `fs:`-relative accesses read and write the guest TEB in guest memory, never the host's `%fs`
**Plans**: TBD
**UI hint**: no

### Phase 10: Deterministic split build and coverage report
**Goal**: One command turns the game folder into a split, byte-identical, optimised Linux executable and a coverage report.
**Mode:** mvp
**Depends on**: Phase 6, Phase 7, Phase 8, Phase 9
**Requirements**: BLD-01, BLD-02, BLD-04, VER-02
**Success Criteria** (what must be TRUE):
  1. The lifted output is split into many `.ll` units, compiled in parallel, and linked into a Linux executable built at `-O2` by default; the executable runs to its first import
  2. Building the same input twice produces byte-identical `.ll` and object outputs, and a byte-compare check in the test run enforces this
  3. Each build writes a coverage report listing unknown instructions, unresolved imports, unresolved indirect sites and the function count
  4. The coverage report's counts match the `analyze` and `inspect` outputs for the same input
**Plans**: TBD
**UI hint**: no

### Phase 11: pert runtime (POSIX backend)
**Goal**: A game project links `pert` (pe-recomp runtime) and gets a working Win32 runtime with default video, audio, input and config backends, any of which it can replace with its own.
**Mode:** mvp
**Depends on**: Phase 8
**Requirements**: RT-03, RT-04, RT-05, RT-06
**Success Criteria** (what must be TRUE):
  1. `pert` is built as a C library by `zig cc` in two parts: a platform-neutral core (guest memory, dispatch, TEB, import-stub logging, backend interfaces) and `pert-posix`, which implements the Win32 imports on POSIX; neither part contains game-specific code
  2. A lifted program linked with `pert-posix` shows the guest's DirectDraw-style framebuffer in a window through the default SDL3 video backend, scaled to the window size
  3. DirectSound-style buffers play, stop and change volume through the default audio backend, and two buffers play at once mixed into one output
  4. Keyboard and mouse state reach the guest through the default input backend, and the default config backend stores and reads key/value settings in a file
  5. An example host in the repo replaces one backend (for example video) through `pert`'s registration interface without changing `pert`, showing how a game project adds features such as fullscreen toggles, mouse grab, light guns or XDG settings
**Plans**: TBD
**UI hint**: no

Decision recorded in this phase: SDL 3.4.22 for the default backends. Only backend files use SDL or other host libraries, so `pert-posix` stays portable to Android (a later milestone).

## Open Decisions

| Decision | Where it is resolved | Why there |
|----------|----------------------|-----------|
| Guest memory placement | Phase 4 (build-time rebase from `.reloc`, default image base 0x10000000; fixed 0x00400000 mapping opt-in) | Lifted code embeds absolute addresses; rebasing the bytes keeps correctness tied to the relocation table; fixed before the first lifted code |
| Codegen tooling | Phase 4 (`zig cc` only) | Avoid system-clang version mixing (Clang 23 vs bundled 22.1.8) |
| Zig `.ll` spike | Phase 4, first plan task | First real lifter output must compile with the pinned toolchain |
| Zydis 32-bit spike | Phase 2, first plan task | Decoder is needed before any analysis |
| Self-modifying-code policy | Phase 2 | Detection belongs with PE checks |
| Calling conventions | Phase 3 (evidence from call sites), Phase 9 (pluggable model; conventions are config data) | Not every game is Watcom-built; the convention is a per-game choice, not toolkit code |
| Lazy vs eager flags | Phase 4 (measured on first hot loop) | Trade-off needs real output |
| Output ABI profile | Phase 4 (first profile: pcrecomp recomp32, so thotd-recomp can consume pe-recomp in Phase 6) | Integrate with a real game early; the profile is generic, the game's host is not |
| x87 precision policy | Phase 5, before the first x87 lift | Affects only x87 code; integer lifting does not depend on it |
| Runtime library | Phase 11 (`pert`: core plus `pert-posix`; SDL3 default backends, replaceable by game projects) | Game projects link a shared runtime; game-specific host features stay in the game project |

## Progress

**Execution Order:**
Phases execute in numeric order: 1 → 2 → 3 → 4 → 5 → 6 → 7 → 8 → 9 → 10 → 11

| Phase | Plans Complete | Status | Completed |
|-------|----------------|--------|-----------|
| 1. Toolkit skeleton and game input | 4/4 | Complete | 2026-12-15 |
| 2. PE parsing and instruction decoding | 6/6 | Complete | 2026-12-16 |
| 3. Function discovery and indirect sites | 7/7 | Complete | 2026-12-16 |
| 4. Integer, flag and control-flow lifting | 9/9 | Complete | 2026-12-17 |
| 5. x87 floating-point lifting | 05-01 to 05-06 code landed, 05-07 and verification open | In progress | - |
| 6. Whole-program lift into a pcrecomp-style host (thotd-recomp integration) | 11 of 12 summarized (06-09 has a run log, no SUMMARY) | In progress: criteria 1, 2 open | - |
| 7. Per-function oracle | 0/TBD | Not started | - |
| 8. Win32 import shims and logging stubs | 0/TBD | Not started | - |
| 9. Calling conventions and SEH frames | 0/TBD | Not started | - |
| 10. Deterministic split build and coverage report | 0/TBD | Not started | - |
| 11. pert runtime (POSIX backend) | 0/TBD | Not started | - |
