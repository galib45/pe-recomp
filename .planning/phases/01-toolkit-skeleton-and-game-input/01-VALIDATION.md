---
phase: "1"
slug: "toolkit-skeleton-and-game-input"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase §6)
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-12-15"
---

# Phase 1 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Zig built-in test runner (`std.testing`), zig 0.17.1 |
| **Config file** | none — plan 01-01 Task 1 adds the `test` step to `build.zig` |
| **Quick run command** | `zig build test` |
| **Full suite command** | `zig build test && zig build && ./zig-out/bin/pe-recomp inspect <fixture.exe>` |
| **Estimated runtime** | ~10 seconds |

---

## Sampling Rate

- **After every task commit:** Run `zig build test`
- **After every plan wave:** Run the full suite command
- **Before `/gsd-verify-work`:** Full suite must be green, and `git status --short` must be clean after an `inspect` run
- **Max feedback latency:** 30 seconds

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 1-01-01 | 01 | 1 | BLD-03 | — | Clean build reports the zig version used | smoke | `zig build` then `--version` matches `zig [0-9]+\.[0-9]+\.[0-9]+` | ❌ W0 | ⬜ pending |
| 1-01-02 | 01 | 1 | INPUT-01 | T-01-02 | `inspect` never writes to the input file | unit | `zig build test` (PE32 fixture, write-gate grep) | ❌ W0 | ⬜ pending |
| 1-01-03 | 01 | 1 | INPUT-01 | — | Non-PE input and directories rejected with a named reason | unit | `zig build test` (64-byte non-MZ, directory arg) | ❌ W0 | ⬜ pending |
| 1-02-01 | 02 | 2 | INPUT-02 | T-02-01 | Config is parsed as data; values never evaluated | unit | `zig build test` (`$(...)` and `{{}}` stay literals or error) | ❌ W0 | ⬜ pending |
| 1-02-02 | 02 | 2 | INPUT-02 | — | Unknown key reported with file and key | unit | `zig build test` | ❌ W0 | ⬜ pending |
| 1-03-01 | 03 | 3 | INPUT-01 | — | Watcom sections sized by SizeOfRawData fallback | unit | `zig build test` | ❌ W0 | ⬜ pending |
| 1-03-02 | 03 | 3 | INPUT-01 | — | Non-system DLLs (import and delay-load) listed as required | unit | `zig build test` (fixture with import and delay directories) | ❌ W0 | ⬜ pending |
| 1-04-01 | 04 | 4 | INPUT-02 | — | `--config` lists four counts; invalid config reported | smoke | `./zig-out/bin/pe-recomp inspect <fixture> --config <cfg>` | ❌ W0 | ⬜ pending |
| 1-04-02 | 04 | 4 | BLD-03 | — | Clean tree after `inspect`; no game bytes in repo | smoke | `git status --porcelain` before and after `inspect` on a generated fixture | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `build.zig` — `test` step (plan 01-01 Task 1)
- [ ] PE32 fixture builder in test code (plan 01-01 Task 2); no game bytes in repo
- [ ] `.gitignore` covering `zig-out/`, `.zig-cache/`, `src/recomp/gen/`, `game/` (plan 01-01)

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| `inspect` on the user's own thotd folder | INPUT-01 | Game files cannot be committed or fixture-built | Plan 01-04 Task 3 checkpoint: run `inspect` on the local folder and confirm the output |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 30s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
