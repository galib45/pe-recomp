---
phase: "2"
slug: "pe-parsing-and-instruction-decoding"
# status lifecycle: draft (seeded by plan-phase) → validated (set by validate-phase §6)
status: draft
nyquist_compliant: false
wave_0_complete: false
created: "2026-12-16"
---

# Phase 2 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | Zig built-in test runner (`std.testing`), zig 0.17.1 |
| **Config file** | `build.zig` `test` step (Phase 1); Phase 2 adds the Zydis, Zycore and test-only Capstone wiring (plans 01 and 06) |
| **Quick run command** | `zig build test` |
| **Full suite command** | `export PE_RECOMP_GAME=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe PE_RECOMP_ORACLE_EXE=/home/galib/recomp-builds/thotd-recomp/game/gamebios.dll && zig build test && zig build && ./zig-out/bin/pe-recomp inspect --histogram "$PE_RECOMP_GAME"` |
| **Estimated runtime** | not measured at planning time |

---

## Sampling Rate

- **After every task commit:** Run `zig build test`
- **After every plan wave:** Run the full suite command
- **Before `/gsd-verify-work`:** Full suite must be green, the `nm` product check must return 0, and `git status --porcelain` must show no game file
- **Max feedback latency:** not measured; the thotd histogram sweep is the longest step

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 2-01-01 | 01 | 1 | DEC-01 | T-02-01, T-02-03 | Vendored sources match pinned hashes; tracer reads the game file read-only | smoke | `zig build && zig build test && ./zig-out/bin/pe-recomp disasm 0x0057abf2 --len 64 "$PE_RECOMP_GAME"` | ❌ W0 | ⬜ pending |
| 2-01-02 | 01 | 1 | DEC-01 | T-02-02 | 13-input decode table (DT-01 to DT-13) passes by name, not enum | unit | `zig build test` (decode table DT-01 to DT-13) | ❌ W0 | ⬜ pending |
| 2-02-01 | 02 | 2 | PE-01 | T-02-05 | A section without file bytes never maps into the file header | unit | `zig build test` (zero-fill, characteristics, offset=none test) | ❌ W0 | ⬜ pending |
| 2-02-02 | 02 | 2 | PE-01 | T-02-04 | Relocation block loop stops on invalid size; thotd totals 50632 / 28902 / 21730 | unit | `zig build test` (relocs.zig, env-gated thotd) | ❌ W0 | ⬜ pending |
| 2-02-03 | 02 | 2 | PE-01 | T-02-06 | Ordinal never read as RVA; names capped; Phase 2 gate on src/pe/ holds | unit + gate | `zig build test && ! grep -rniE 'writeInt.*(iat|thunk)|(iat|thunk).*writeInt|patch' src/pe/` | ❌ W0 | ⬜ pending |
| 2-03-01 | 03 | 3 | PE-01 | — | image and VA lines; named thotd lines present | smoke | `zig build && ./zig-out/bin/pe-recomp inspect "$PE_RECOMP_GAME"` + grep `entry_va=0x0057abf2`, `va=0x00410000` | ❌ W0 | ⬜ pending |
| 2-03-02 | 03 | 3 | PE-01 | T-02-07 | Names sanitised; no IAT slot or per-site line; named relocation lines present | unit + smoke | `zig build test` + grep `relocations total=50632`, `reloc_section name=BEGTEXT highlow=28902` | ❌ W0 | ⬜ pending |
| 2-04-01 | 04 | 4 | PE-02 | T-02-09 | Exact section names and executable entropy 7.2 refuse; hints never refuse | unit | `zig build test` (protect.zig, env-gated thotd) | ❌ W0 | ⬜ pending |
| 2-04-02 | 04 | 4 | PE-02 | T-02-10 | [code] allow_writable_executable is data; unknown key errors | unit | `zig build test && grep -c allow_writable_executable README.md` | ❌ W0 | ⬜ pending |
| 2-04-03 | 04 | 4 | PE-02, DEC-01 | T-02-12a | Refused file decodes nothing; outside-section VA refused; chain stops on failure | smoke + unit | `inspect` grep `protection: none` then `disasm 0x00401000` exit 1 and grep `outside every section` (chained with &&) | ❌ W0 | ⬜ pending |
| 2-05-01 | 05 | 5 | DEC-01 | — | classify: SSE2MMX in SSE2, MMX in other (Open Question 4 resolved) | unit | `zig build test` (classify, 10 forms) | ❌ W0 | ⬜ pending |
| 2-05-02 | 05 | 5 | DEC-01 | T-02-13 | Sweep labelled linear-sweep; 2-undecodable example correct; thotd x87=113507, SSE=60 | unit + smoke | `zig build test` + grep `group=x87 count=113507`, `group=SSE count=60` | ❌ W0 | ⬜ pending |
| 2-06-01 | 06 | 3 | DEC-01 | T-02-14, T-02-15 | Capstone vendored at 5.0.9 with hash; absent from product binary | build + gate | `zig build && test "$(nm zig-out/bin/pe-recomp \| grep -cwE 'cs_open\|cs_disasm\|cs_close')" -eq 0` | ❌ W0 | ⬜ pending |
| 2-06-02 | 06 | 3 | DEC-01 | T-02-16a | Oracle agrees on 12 of 13 DT inputs and gamebios; thotd divergence at 0x0053144C named | unit (oracle) | `zig build test --summary all` with PE_RECOMP_GAME and PE_RECOMP_ORACLE_EXE exported | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

*Status note at planning time: no verify body has been run; every row is pending. Rows with `❌ W0` need the code from their plan to exist first.*

---

## Wave 0 Requirements

- [ ] `third_party/zydis/`, `third_party/zycore/` — vendored with SHA-256 recorded (plan 01 Task 1)
- [ ] `src/x86/zydis_shim.c`, `src/x86/decode.zig` — flat decoder boundary and Insn struct (plan 01 Tasks 1 and 2)
- [ ] `src/disasm.zig` — tracer test (plan 01 Task 1 Step 1 RED)
- [ ] `src/pe/relocs.zig`, `src/pe/imports.zig` extensions — relocation and name tests (plan 02)
- [ ] `src/pe/protect.zig`, `src/config/config.zig` `[code]` table (plan 04)
- [ ] `src/x86/histogram.zig` (plan 05)
- [ ] `third_party/capstone/`, `test/capstone_oracle.c`, `src/x86/oracle_test.zig` (plan 06)

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| Real game file checks (thotd entry VA, histogram counts, relocation totals) | PE-01, PE-02, DEC-01 | The game files are the user's own and are never committed; env-gated tests skip when unset | Export PE_RECOMP_GAME and PE_RECOMP_ORACLE_EXE to the local paths and run the full suite command |
| Packed-sample entropy calibration | PE-02 | No packed 32-bit PE exists on this machine; the 7.2 threshold is uncalibrated | Supply a user-owned packed sample outside the repo; record the measured entropy in the SUMMARY |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency measured and recorded
- [ ] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
