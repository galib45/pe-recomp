---
phase: "4"
slug: "integer-flag-and-control-flow-lifting"
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-12-17"
---

# Phase 4 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution. Source: 04-RESEARCH.md § Validation Architecture.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Zig built-in `test` blocks (Zig 0.17.1) plus build.zig run steps for the C harness and the i386 oracle |
| **Config file** | `build.zig` |
| **Quick run command** | `zig build test` |
| **Full suite command** | `zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe` |
| **Estimated runtime** | ~60 seconds (unit seconds; each gated lift ~6 s analysis + ~1 s `zig cc`) |

---

## Sampling Rate

- **After every task commit:** Run `zig build test`
- **After every plan wave:** Run `zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe`
- **Before `/gsd-verify-work`:** Full suite must be green
- **Max feedback latency:** 120 seconds

---

## Per-Task Verification Map

Filled by the planner from the PLAN.md task `<verify>` blocks. Requirement coverage the plans must provide:

| Req / SC | Behavior | Test Type | Automated Command |
|----------|----------|-----------|-------------------|
| LIFT-01 / SC1 | `lift --function` writes `sub_XXXXXXXX.ll`, no `target triple`/`datalayout`; unsupported instruction → exit 1 naming VA and mnemonic, no file | unit + CLI | `zig build test` |
| LIFT-01 / SC1 | Each Phase 4 instruction form matches the CPU (corpus snippets, fixed-seed random + edge inputs, compared via harness vs `oracle32`) | integration | `zig build test` |
| SC2 | thotd 0x00426E68 and 0x0047694C: lifted output == oracle output of the original bytes | integration, env-gated | `zig build test -Dgame=...` |
| RT-01 / SC3 | Rebase unit tests (delta applied, ImageBase patched, refusals); manifest records linked and original ImageBase | unit | `zig build test` |
| RT-01 / SC3 | Shifted base 0x10000000 vs 0x20000000 give identical output; negative control (one skipped fixup) produces a diff | integration | `zig build test` / `-Dgame=...` |
| SC4 | No `nsw nuw exact inbounds nneg disjoint samesign` in lifter output | unit | `zig build test` |
| SC5 | recomp32 externs and `void @sub_XXXXXXXX()` link against a C host using `recomp_types.h` types | unit + link | `zig build test` |
| Determinism | Same input twice → byte-identical `.ll`, manifest, `.o` | unit + integration | `zig build test` |
| Flag decision | Hot-loop body at `-O2` has no materialisation of unread flags; per-exit cost recorded | scripted measure | `zig cc -S -O2` + grep |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `test/lift/harness.c` — recomp32 test host
- [ ] `test/lift/oracle32.c` — i386 oracle under seccomp strict
- [ ] synthetic instruction corpus + fixture PE builder (our own bytes, committable)
- [ ] build.zig steps: lift → compile `.ll` → run harness → compare with oracle (`-Dnative-oracle` option)
- [ ] decoder shim extension with updated size test

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Flag cost on a real hot loop | Flag decision | A measurement to record, not a pass/fail | Lift a hot-loop function, `zig cc -S -O2`, inspect the loop body, record per-exit cost in the plan SUMMARY |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 120s
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
