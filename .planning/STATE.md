---
gsd_state_version: "1.0"
current_phase: 4
current_phase_name: Integer, flag and control-flow lifting
current_plan: 2
status: executing
stopped_at: Completed 04-01-PLAN.md
last_updated: "2026-12-17T12:45:21.173Z"
last_activity: 2026-12-17
last_activity_desc: Phase 3 verification passed — all 4 success criteria verified; CC evidence output confirmed (1737 functions, cc_total=1737)
state_head: 50cdc9e5039f58ad81f742ffa9cb1fb0c2c71142
progress:
  total_phases: 11
  completed_phases: 3
  total_plans: 26
  completed_plans: 18
  percent: 27
---

# Project State

## Project Reference

See: .planning/PROJECT.md (updated 2026-12-15)

**Core value:** Lift a user-supplied 32-bit Windows executable to LLVM IR and build a working native Linux binary, with the lifter proven correct per function and each build's gaps reported.
**Current focus:** Phase 4 - Integer, flag and control-flow lifting (Phase 3 complete)

## Current Position

Phase: 4 (Integer, flag and control-flow lifting) — PLANNED
Current Plan: 3
Total Plans in Phase: 9
Status: Ready to execute (plan 04-03)
Last activity: 2026-12-17 - Phase 3 verification passed — all 4 success criteria verified; CC evidence output confirmed (1737 functions, cc_total=1737)

Progress: [███░░░░░░░] 27%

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

## Accumulated Context

### Decisions

- Roadmap: 11 MVP vertical-slice phases on the Linux path; Windows and Android are milestone 2 and have no phases.
- Roadmap: Phase 4 fixes guest memory placement as build-time rebase (fixups applied to the image bytes, per pcrecomp `tools/pe/rebase.py`), with fixed 0x00400000 mapping as opt-in, default image base 0x10000000 (Linux-probed; Windows and Android unverified), and `zig cc` as the only codegen compiler.
- Roadmap: x87 precision policy is decided in Phase 7, before any x87 lift.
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

### Pending Todos

None yet.

### Blockers/Concerns

None yet.

## Deferred Items

| Category | Item | Status | Deferred At | Milestone |
|----------|------|--------|-------------|-----------|
| *(none)* | | | | |

## Session Continuity

Last session: 2026-12-17T12:45:21.115Z
Stopped at: Completed 04-01-PLAN.md
Resume file: None
