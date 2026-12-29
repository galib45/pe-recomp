---
gsd_state_version: "1.0"
current_phase: 6
current_phase_name: Whole-program lift into a pcrecomp-style host
current_plan: 9
status: in_progress
stopped_at: 06-11 ledger written; Phase 6 criteria 1 and 2 open
last_updated: "2026-12-30T01:55:00.000Z"
last_activity: 2026-12-30
last_activity_desc: Linux MVP build of thotd (06-09), RT-01 probe (06-10), 06-11 ledger, x87 lifting started (05-01, 05-02)
state_head: 95dcf74
progress:
  total_phases: 11
  completed_phases: 4
  total_plans: 26
  completed_plans: 24
  percent: 92
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-15)

**Core value:** Lift a user-supplied 32-bit Windows executable to LLVM IR and build a working native Linux binary, with the lifter proven correct per function and each build's gaps reported.
**Current focus:** Phase 5 - x87 floating-point lifting (Phase 6 open on criteria 1 and 2)

## Current Position

Phase: 6 (whole-program lift into thotd-recomp) - 06-01 to 06-10 done, 06-11 ledger written; phase not passed (criteria 1 and 2 open, INT-01 Pending)
Status: MVP reached 2026-12-30: thotd builds, reaches the title screen and plays on Linux (06-09-RUN-LOG.md)
Gaps (2026-12-30, at e707add): 177 of 4169 functions fall back (with the thotd config). The game was last built and run at 951dd82, before the analysis and segment-register changes. The game change is a patch (06-09-thotd.patch) not yet applied to thotd-recomp
Old-C functions actually called in an 80 s headless run (at f8dc45d, 16): 0057BC33 0059368D 005936C6 0058781F 00593666 0058E221 00563440 005796F4 0058D054 00411940 0041196C 00411A60 00587F8A 0058E914 0043E304 004776C8. Menus/attract only. The thotd seed list is still needed (without it: 3059 functions instead of 4169); seed 0x0044B070 should be 0x0044B071 (now in 06-09-thotd.patch). Log old-C calls with THOTD_LOG_OLDC=1 (see README). In progress: fs: and leftover instructions, native mid-function entries, setjmp/longjmp
Phase 5: 05-01, 05-02 and most of 05-03 to 05-06 landed in 2607f00 and 1b7db56 without per-plan summaries; 05-07 and verification open. x87 drift not measured; game rendering with lifted x87 not compared with the old build
Next: compare frames of the x87 build with the old build, then close Phase 5

## Performance Metrics

**Velocity:**
- Total plans completed: 10
- Average duration: ~45 minutes
- Total execution time: ~7.5 hours

**By Phase:**

| Phase | Plans | Total | Avg/Plan |
|-------|-------|-------|----------|
| 1 | 4 | ~3 hours | ~45 min |
| 2 | 6 | ~4.5 hours | ~45 min |
**Per-Plan Metrics:**

| Plan | Duration | Tasks | Files |
|------|----------|-------|-------|
| Phase 02 P06 | 3600 | 2 tasks | 97 files |
| Phase 2 P04 | 7200 | 3 tasks | 6 files |
| Phase 2 P05 | 3600 | 2 tasks | 3 files |
| Phase 3 P01 | ~11 min | 4 tasks | 8 files |
| Phase 3 P02 | ~12 min | 3 tasks | 4 files |
| Phase 3 P03 | ~45 min | 4 tasks | 5 files |
| Phase 3 P04 | ~45 min | 3 tasks | 3 files |
| Phase 3 P05 | 8 min | 2 tasks | 2 files |
| Phase 3 P06 | ~50 min | 3 tasks | 3 files |
| Phase 4 P01 | unknown | 2 tasks | 7 files |
| Phase 4 P03 | unknown | 3 tasks | 8 files |
| Phase 4 P04 | unknown | 3 tasks | 10 files |
| Phase 4 P05 | unknown | 3 tasks | 7 files |
| Phase 4 P06 | unknown | 3 tasks | 7 files |
| Phase 4 P07 | unknown | 3 tasks | 10 files |
| Phase 4 P08 | unknown | 3 tasks | 3 files |
| Phase 4 P09 | unknown | 3 tasks | 4 files |

## Accumulated Context

### Decisions

- Roadmap: 11 MVP vertical-slice phases on the Linux path; Windows and Android are milestone 2 and have no phases.
- Roadmap: Phase 4 fixes guest memory placement as build-time rebase (fixups applied to the image bytes, per pcrecomp `tools/pe/rebase.py`), with fixed 0x00400000 mapping as opt-in, default image base 0x10000000 (Linux-probed; Windows and Android unverified), and `zig cc` as the only codegen compiler.
- Roadmap: x87 precision policy is decided in Phase 5, before any x87 lift. Decided 2026-12-18 by the user: 64-bit doubles with documented drift (Phase 5 P5-01).
- Roadmap: SDL3 for the Linux backend (decided in Phase 10).
- Phase 2: Instruction decoding uses Zydis 4.1.1 with Zycore 1.5.2, vendored C, built with `zig cc` (D-01).
- Phase 2: `disasm <hexVA> --len <bytes>` uses absolute VA = ImageBase + RVA (D-02).
- Phase 2: Undecodable bytes exit 1 with address and status (D-03).
- Phase 2: Zycore version corrected to 1.5.2 (pinned by Zydis wrap file).
- Phase 2: Zero-fill rule locked - sections without file bytes never map to file offsets.
- Phase 2: Phase 1 gate retired (no thunk/IAT refs in imports.zig); replaced by Phase 2 gate (no thunk/IAT writes, no patch helpers in src/pe/).
- [Phase 02]: Capstone 5.0.9 vendored as test-only oracle with verified SHA-256 hash
- [Phase 02]: DT-01 through DT-13 decode table tests pass with Zydis/Capstone mnemonic alias table
- [Phase 02]: Capstone excluded from product binary (nm check passes)
- [Phase 02]: Batch decode oracle tests (gamebios, thotd) pass with named-divergence handling; DT-01 through DT-13 single-instruction oracle tests pass
- [Phase 2]: Section-name table: 13 exact 8-byte matches from pcrecomp SUSPECT_SECTION_NAMES (.bind, stxt2, stxt371, .cms_t, .cms_d, UPX0, UPX1, .aspack, .adata, .vmp0, .vmp1, .themida, .petite)
- [Phase 2]: Byte-signature hints: 10 entries kept (SafeDisc, Macrovision, secdrv, ~df39, CLCD, dplayerx.dll, SecuROM, CMS_t, UPX!, PECompact); 9 dropped (BoG_, stxt, .icd, AddD, .aspack, .adata, .petite, .vmp0, .themida)
- [Phase 2]: Entropy threshold 7.2 on executable sections only, whole-section bytes, UNCALIBRATED (no packed samples on this machine); thotd BEGTEXT entropy 6.08
- [Phase 2]: W+X warning with config [code] allow_writable_executable list; lifting refused unless section listed
- [Phase 2]: disasm error messages: 'outside every section', 'in section X, which has no file bytes', 'undecodable at 0xVA, bytes XX XX, status 0xSTATUS'
- [Phase 2]: Histogram classifier order by ISA/category names: X87 -> x87; CALL/RET/UNCOND_BR/COND_BR/INTERRUPT/SYSCALL/SYSRET -> control; SSE/SSE3/SSSE3/SSE4* -> SSE; SSE2/SSE2MMX -> SSE2; I86/PPRO -> integer; else other. Resolves Open Question 4: SSE2MMX in SSE2, MMX in other
- [Phase 2]: `inspect --histogram` linear sweep over executable sections (header says mode=linear-sweep includes-data), top 8 mnemonics per group sorted count-desc then mnemonic-asc, first 10 undecodable samples, one-byte resync; runs after protection check and prints nothing on refusal (exit 1). Options parse in any order
- [Phase 2]: thotd BEGTEXT histogram measured: instructions=565351, undecodable=1165, first undecodable VA 0x00412c42, x87=113507, SSE=65, SSE2=0, integer=374479, control=53615, other=23685. SSE=65/other=23685 differs from stale research 60/23690 because SSE includes the SSE3 family (5 SSE3 fisttp forms move to SSE). Per-group mnemonic maps split push into integer=35014 and other=4710 (total 39724)
- [Phase 2]: Verification: 198/198 env-gated tests pass with fresh cache (147 root + 51 oracle); Capstone symbols in product = 0; thotd histogram sweep ~3.0s
- [Phase 03 P06]: Function size uses first-claim block ownership (min-VA start order, covered map makes first decode final); size = max end of owned blocks minus start VA.
- [Phase 03 P06]: Calling-convention evidence: per-function register write counts at direct call sites (eax, ecx, edx, ebx, esi, edi, ebp) with cc=unknown; verdict deferred to Phase 4.
- [Phase 03 P06]: Output contract: 9-step sequence (functions, rejections+reloc_skipped, tables, combined sites, tail calls+unreached_code_bytes, CC lines, undecodable samples, ambiguous lines, exclusion bound info); each list VA-sorted with trailing total.
- Roadmap (2026-12-17): pe-recomp is a game-neutral toolkit plus runtime. Phase 8 is now pluggable calling conventions (conventions are config data; Watcom is one built-in). Phase 10 is `pert` (pe-recomp runtime: core plus `pert-posix` for Linux and later Android) with default SDL3 video, audio, input and config backends that game projects can replace. The old Phase 11 (audio and settings) was removed; fullscreen, mouse grab, light guns and XDG settings belong to game projects.
- Roadmap (2026-12-17, reorder): integrate early with thotd-recomp. Order is now 4 integer lifting (with an output ABI profile; first profile = pcrecomp recomp32 host interface) → 5 x87 → 6 whole-program lift into thotd-recomp's host → 7 oracle → 8 shims → 9 calling conventions/SEH → 10 split build → 11 pert. Rule for changes found in integration: needs only PE/x86/Win32 semantics → pe-recomp; a choice for one game → the game project.
- [Phase 03 follow-up]: gap vs pcrecomp's 10,839 explained (labels counted as functions, unrelocated byte-scan junk, raw E8/E9 targets); unreached_code_bytes fixed to count every covered byte (thotd 1,011,883).
- [Phase 03 P06]: thotd regression pins: 11 values measured from first run + 6 independent expectations; env-gated test `analyze thotd pins`.
- [Phase 4]: Eager per-register stores for the tracer; flags are not published yet (mask 0); plan 03 adds flag publication
- [Phase 4]: ret lowering pops the return address (esp = esp + 4) to match native ret; without it the harness esp_delta differs from the oracle
- [Phase 4]: Output folder may not be the input folder or inside it (T-04-02); the default src/recomp/gen is refused when the input sits in the repo root
- [Phase 4 P03]: Flags are eager i1 allocas; FK_EFLAGS (kind 8) is the only accepted entry kind, other kinds trap (llvm.trap) until Phase 6 adds them
- [Phase 4 P03]: inc and dec compare CF (mask 0x8D5), since CF is defined as unchanged; the plan's 0x8D4 dropped that check
- [Phase 4 P03]: The decoder sign-extends imm8 into the 64-bit imm field (measured: add eax, -1 gives size_bits 8, imm 0xffffffffffffffff); lowering sign-extends from the encoded size either way
- [Phase 4 P04]: Leaders come from incoming-edge counts after decoding (a VA is a leader unless its one incoming edge is a plain fall-through); overlapping decodes split correctly
- [Phase 4 P04]: A branch or fall-through into another function start is a tail block (b_<start>: publish, musttail, ret void); one rule for jmp, jcc and fall-through
- [Phase 4 P04]: lift --function must be a start analyze reports on the rebased copy; config VA lists (entry, seeds, skip) shift by the rebase delta
- [Phase 4 P04]: Loop masks in the corpus use 0x8C5 (AF undefined on the jz path after test); the oracle restores esp after the call so ret imm16 callees work
- [Phase 4 P04]: Calls, indirect jumps and table switches refuse by name until plan 05; 16-bit ret, push, pop refuse by name
- [Phase 4 P06]: Shifts run in i64 on a count of 0..63 and truncate, so no LLVM shift is poison; a masked count of zero selects the old destination and flags. rcl and rcr are a closed form in i64 (no loop, no counter alloca)
- [Phase 4 P06]: Division faults (zero divisor, INT64_MIN / -1, quotient over 32 bits) are llvm.trap blocks reached before the division; the 8- and 16-bit divide is refused by name. Fault cases: lifted ends by SIGILL, native by SIGFPE
- [Phase 4 P06]: DF is a function-local alloca, clear at entry, not in FK_EFLAGS; assumed clear across guest calls. pushfd and popfd read and write it
- [Phase 4 P06]: Corpus Case.constrain rewrites a vector's registers before it is written (divide vectors are kept clear of the faults); the corpus slot area is at 128 (extra_slot0)
- [Phase 4 P06]: A flag case whose instruction takes flags from the stack address (sub esp) cannot be compared across the harness and native stacks; the frame uses lea
- [Phase 4 P08]: The corpus fixture's absolute operands are HIGHLOW sites; delta-0 runs are unchanged. A shifted-base negative control (skipped fixup) makes the lifted read unmapped: SEGV at both bases, synthetic and thotd
- [Phase 4 P08]: thotd flag masks are derived from Zydis, not typed: 0x00426E68 compares 0x0C5, 0x0047694C compares 0x001 (CF only, the rule is the intersection over all writers in the function)
- [Phase 4 P09]: recomp32 is the only Phase 4 output profile, and the base is a per-build option (`--base`, `[image] base`, default 0x10000000); thotd integration sets 0x00400000 (OD-1)
- [Phase 4 P09]: The calling-convention verdict moved to Phase 9, because the recomp32 profile passes every register through globals and needs no convention to be chosen (OD-3)
- [Phase 4 P09]: The RT-01 product-level reservability check is deferred to Phase 11 (pert); the Phase 4 check is the harness check (OD-4)
- [Phase 4 P09]: The flag model is eager per-flag i1, kept. Measured on thotd loops 0x0044343C (loop_flag_insns=0, exit_flag_stores=4, exit_popcnt=0) and 0x00425828 (same counts) after zig cc -O2: no flag work survives in a loop body, so the lazy-flag alternative is not needed now
- [Phase 4 P09]: The native i386 oracle runs on this kernel (7.3.9-1-cachyos); `oracle32 --selftest` exits 0 (stc sets CF, clc clears it) and the corpus runs it under SECCOMP_MODE_STRICT
- [Phase 4 P09]: lift accepts FK_EFLAGS (flag kind 8) only; other entry kinds trap (llvm.trap). Phase 6 must add the other kinds before a thotd function that enters with another kind can lift
- [Phase 4 P09]: DF is assumed clear across guest calls (function-local alloca, cleared at entry, not published through FK_EFLAGS); Phase 6 decides whether DF crosses the host boundary
- [Phase 4 P09]: The only name the phase added beyond recomp_types.h is `pe_recomp_unresolved(uint32_t)`; Phase 6 confirms it or picks the host's name

- Phase 6: decisions D-01 to D-20 are in phases/06-*/06-PLANNING-DECISIONS.md; differences and proof table in 06-DIFFERENCES.md
- Phase 6: recorded suite at 5a9714a is gated 441 passed, 1 skipped; ungated not recorded

### Pending Todos

None yet.

### Blockers/Concerns

None yet.

## Deferred Items

| Category | Item | Status | Deferred At | Milestone |
|----------|------|--------|-------------|-----------|
| Calling-convention verdict | Phase 9 (recomp32 needs none; OD-3) | Deferred | 2026-12-17 | Milestone 1 |
| RT-01 product-level reservability check | Phase 11 (pert; OD-4) | Deferred | 2026-12-17 | Milestone 1 |
| Flag kinds other than 8 | Phase 6 | Lift traps on other kinds | 2026-12-17 | Milestone 1 |
| `pe_recomp_unresolved` name | Phase 6 | Confirm or pick the host's name | 2026-12-17 | Milestone 1 |
| DF across the host boundary; import thunk bridging | Phase 6 | Undecided | 2026-12-17 | Milestone 1 |
| Data-dependent exit flags cost | Phase 6 (if the exit stores matter) | Not measured; the Phase 4 loops have constant exit flags | 2026-12-17 | Milestone 1 |
| Criterion 1: functions with unknown instructions are fallbacks, not logged traps (D-18) | Phase 6 | Open: reword or lift more | 2026-12-30 | Milestone 1 |
| Criterion 2: old-C bodies, trap stubs, host edits, unapplied patch | Phase 6 / 5 | Open | 2026-12-30 | Milestone 1 |
| x87 lifting | Phase 5 | Open | 2026-12-30 | Milestone 1 |
| setjmp/longjmp generic mechanism | Phase 9 | Open; old C used | 2026-12-30 | Milestone 1 |
| analyze cross-check of runtime misses; DF across calls | Phase 6 | Not done / undecided | 2026-12-30 | Milestone 1 |

## Session Continuity

Last session: 2026-12-17T15:30:00.000Z
Stopped at: Completed 04-09-PLAN.md (Phase 4 complete)
Resume file: None
