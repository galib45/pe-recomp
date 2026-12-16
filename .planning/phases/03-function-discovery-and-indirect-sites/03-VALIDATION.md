---
phase: "03"
slug: "function-discovery-and-indirect-sites"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase §6)
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-12-16"
---

# Phase 3 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Zig built-in `test` blocks (Zig 0.17.1) |
| **Config file** | `build.zig` (`unit_tests` at line 84, `oracle_tests` at line 151, `test` step at line 153) |
| **Quick run command** | `zig build test` |
| **Full suite command** | `PE_RECOMP_GAME=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe zig build test` |
| **Estimated runtime** | ~60 seconds (to be measured at Wave 0) |

---

## Sampling Rate

- **After every task commit:** Run `zig build test`
- **After every plan wave:** Run `PE_RECOMP_GAME=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe zig build test`
- **Before `/gsd-verify-work`:** Full suite must be green
- **Max feedback latency:** 120 seconds

---

## Per-Task Verification Map

Filled per task by the planner when PLAN.md files are written. Requirement coverage seeded from RESEARCH.md:

| Req ID | Behavior | Test Type | Automated Command | File Exists |
|--------|----------|-----------|-------------------|-------------|
| ANL-01 | Clue set from entry, seeds, call, data pointer; each function records its clue | unit (synthetic PE) | `zig build test` | ❌ W0 (`src/analyze/discover.zig`) |
| ANL-01 | Call target outside code is rejected with reason (D-02) | unit | `zig build test` | ❌ W0 |
| ANL-01 | Thunk run of 16 is a table of starts; 15 is not (D-04) | unit | `zig build test` | ❌ W0 |
| ANL-02 | `jmp [table+idx*4]` resolved with entry count (D-09/D-11) | unit (synthetic table) | `zig build test` | ❌ W0 |
| ANL-02 | `call eax`, `call [mem]`, `jmp eax` listed unresolved with reason (D-10) | unit | `zig build test` | ❌ W0 |
| SC2 | Table bytes not decoded as code (D-05) | unit | `zig build test` | ❌ W0 |
| Decoder | Operand export matches Zydis for representative forms | unit | `zig build test` | ❌ W0 (`src/x86/decode.zig`) |
| Relocs | Site iterator count equals `highlow_total` | unit | `zig build test` | ❌ W0 (`src/pe/relocs.zig`) |
| Baseline | thotd function count, table count, unresolved count | env-gated (`PE_RECOMP_GAME`) | `PE_RECOMP_GAME=... zig build test` | ❌ W0 (record once, then pin) |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `src/analyze/discover.zig` and `src/analyze/tables.zig` — clue and table tests
- [ ] `src/analyze.zig` — command handler and output tests (follow `src/inspect.zig` test pattern)
- [ ] `src/x86/decode.zig` — size test update to the new `Insn` size and operand tests
- [ ] `src/pe/relocs.zig` — site iterator test
- [ ] `src/main.zig` — add `_ = @import("analyze.zig");` to the test block and replace the `analyze` `.handler = null`
- [ ] Baseline thotd counts recorded as env-gated expectations (no expected count exists yet)

Test fixtures: `pe32.build` and `pe32.importImage` already build synthetic PE32 images in memory, so no game bytes are committed.

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Unresolved-site list on thotd is readable at its real size (~1,470 raw hits before decode filtering) | ANL-02 | Judgement of output usability, not correctness | Run `pe-recomp analyze` on thotd.exe and review the unresolved section |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 120s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
