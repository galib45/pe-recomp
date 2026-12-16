---
phase: 02-pe-parsing-and-instruction-decoding
plan: 05
type: execute
status: complete
subsystem: instruction-histogram
tags: [histogram, classify, linear-sweep, inspect, thotd-verified]
dependency_graph:
  requires: [DEC-01, PE-02]
  provides: [DEC-01]
  affects: [inspect]
tech_stack:
  added: []
  patterns:
    - "Classify by Zydis ISA/category name strings, never enum numbers"
    - "Linear sweep over executable section bytes with one-byte step on undecodable bytes"
    - "Per-group mnemonic hash maps so the same mnemonic in different groups does not cross-count"
    - "Top lists sorted by count descending, then mnemonic ascending; fixed limits 8 top and 10 undecodable samples"
key_files:
  created:
    - src/x86/histogram.zig
  modified:
    - src/inspect.zig
    - src/main.zig
decisions:
  - "Resolved research Open Question 4: SSE2 group includes ISA names SSE2 and SSE2MMX; MMX stays in other. SSE group includes SSE, SSE3, SSSE3 and SSE4* family names; SSE3/SSSE3/SSE4 family members count as SSE."
  - "Classifier order follows research Pattern 3: ISA X87 -> x87; control-flow category names CALL/RET/UNCOND_BR/COND_BR/INTERRUPT/SYSCALL/SYSRET -> control; ISA SSE/SSE3/SSSE3/SSE4* -> SSE; ISA SSE2/SSE2MMX -> SSE2; ISA I86/PPRO -> integer; else other."
  - "Sweep prints at most 8 top mnemonics per group and the first 10 undecodable samples; an undecodable position counts once, records its VA/up-to-15 bytes/status, and advances exactly one byte."
  - "inspect --histogram runs after the protection check, only when there is no refusal; a refused file prints no histogram and exits 1. Options parse in any order."
  - "Sweep every executable section in table order into memory first, then print (read-before-print)."
metrics:
  duration_seconds: 3600
  tasks_completed: 2
  files_changed: 3
actuals:
  tokens: 42000
  tasks: 2
  commits: 1
plan_head_before: "f28bd57"
plan_head_after: "pending"
---

# Phase 02 Plan 05: Instruction Histogram Summary

**One-liner:** Added `src/x86/histogram.zig` (ISA/category classifier, linear-sweep counter, top-mnemonic lists, undecodable samples) and wired `inspect --histogram`, verified against thotd BEGTEXT.

## Work Completed

### Task 1: `classify()` and `Group`
- Added `Group` enum: `x87, SSE, SSE2, integer, control, other`, with fixed output order and names.
- `classify(insn)` compares Zydis ISA and category name strings only, never numeric enum values:
  1. ISA `"X87"` -> x87.
  2. Category `CALL`, `RET`, `UNCOND_BR`, `COND_BR`, `INTERRUPT`, `SYSCALL`, `SYSRET` -> control.
  3. ISA `"SSE"`, `"SSE3"`, `"SSSE3"`, or prefix `"SSE4"` -> SSE.
  4. ISA `"SSE2"` or `"SSE2MMX"` -> SSE2.
  5. ISA `"I86"` or `"PPRO"` -> integer.
  6. Everything else (including `"MMX"` and `"PENTIUMMMX"` forms) -> other.
- **Open Question 4 resolved in code:** SSE2MMX classifies as SSE2; MMX classifies as other.
- Ten classification tests cover fld, fstp, addps, pxor (SSE2 not integer), call, jz, add, MMX movd, SSE3 haddps (SSE group), SSE2MMX paddq (SSE2 group) and SSE4 roundss (SSE group).
- Probe-verified Zydis names used by the tests: `d9 c0` -> mnem=fld isa=X87 cat=X87_ALU; `dd d8` -> isa=X87; `0f 58 c1` -> isa=SSE; `66 0f ef c0` -> isa=SSE2; `e8 10 00 00 00` -> isa=I86 cat=CALL; `74 05` -> cat=COND_BR; `0f 6e c0` -> isa=PENTIUMMMX; `f2 0f 7c c1` -> haddps isa=SSE3; `0f d4 c1` -> paddq isa=SSE2MMX; `66 0f 3a 0a c1 00` -> roundss isa=SSE4.

### Task 2: Linear sweep, top mnemonics and `inspect --histogram`
- `sweep(gpa, bytes, va)` decodes each position with `decodeOne`:
  - Success: add instruction length, classify group, increment group count and mnemonic count.
  - Failure: count one undecodable byte, record the first 10 samples (`va`, up to 15 bytes, status), advance exactly one byte and continue.
- Per-group mnemonic maps (`[group_count]StringHashMap(u32)`) prevent cross-group mixing when the same mnemonic appears in different groups (verified for `fisttp`, SSE3 vs SSE3X87).
- Top lists keep up to 8 per group, sorted by count descending then mnemonic ascending; deterministic ties tested.
- `inspect` option parsing now accepts path and flags in any order (`inspect --histogram <exe>` and `inspect <exe> --histogram`), with usage text including `[--histogram]`.
- `--histogram` sweeps each executable section in table order (header order), after the protection check and only when not refused. All sweeps are collected in memory before any printing.
- Output formats implemented exactly:
  - `histogram section=<name> range=0x<8hex>-0x<8hex> mode=linear-sweep includes-data instructions=<n> undecodable=<n>`
  - `group=<name> count=<n>` for x87, SSE, SSE2, integer, control, other
  - `top group=<name> mnemonic=<m> count=<n>` (up to 8 per group)
  - `undecodable_at=0x<8hex> bytes=<hex> status=0x<8hex>` (first 10 only)
- Refusal test: `UPX0` section fixture prints `protection: refused: UPX (section_name UPX0)`, no `histogram` line, exits 1.
- Multi-section test confirms one header per executable section only, `.data` skipped, and path/flag order variations.

## Test Byte / Plan Corrections

The plan's suggested test bytes for some cases did not match Zydis 4.1.1 behavior; verified by probe and corrected in tests while preserving the intended behaviour:

| Plan bytes | Actual Zydis behavior | Test bytes used | Resulting form |
|---|---|---|---|
| `0f a7 c1` (called cmpeqps/SSE3) | Undecodable (Zydis rejects) | `f2 0f 7c c1` | `haddps`, ISA SSE3 |
| `66 0f 3a 08 c1 00` (called roundss, expected SSE2MMX) | `roundps`, ISA SSE4 (SSE group) | `0f d4 c1` | `paddq` MMX, ISA SSE2MMX (SSE2 group) |
| SSE4/SSE3 classification check | — | `66 0f 3a 0a c1 00` | `roundss`, ISA SSE4 (SSE group) |

`0f 6e c0` (`movd` MMX) is ISA `PENTIUMMMX` and correctly falls to `other`.

## thotd BEGTEXT Measured Values

Command: `./zig-out/bin/pe-recomp inspect --histogram /home/galib/recomp-builds/thotd-recomp/game/thotd.exe`

Header: `histogram section=BEGTEXT range=0x00410000-0x00597000 mode=linear-sweep includes-data instructions=565351 undecodable=1165`

| Value | Research/plan expectation | Measured | Status |
|---|---:|---:|---|
| instructions | 565351 | 565351 | match |
| undecodable | 1165 | 1165 | match |
| group=x87 | 113507 | 113507 | match |
| group=SSE | 60 | **65** | **differs (see below)** |
| group=SSE2 | 0 | 0 | match |
| group=integer | 374479 | 374479 | match |
| group=control | 53615 | 53615 | match |
| group=other | 23690 | **23685** | **differs (see below)** |
| first undecodable | VA 0x00412c42 | `undecodable_at=0x00412c42 bytes=f0272e01d944240cd94004d8c9d944 status=0x80200004` | match |

Group counts sum exactly to instructions: `113507 + 65 + 0 + 374479 + 53615 + 23685 = 565351`.

**SSE/other discrepancy explanation:** The research measurement counted only ISA `SSE` (and `SSE2`), putting SSE3/SSSE3/SSE4-family instructions in `other`; the plan's Open Question 4 resolution and classifier include the SSE3/SSSE3/SSE4 family in the SSE group. thotd has 5 SSE3 `fisttp` forms (the `db`/`/1` form, ISA `SSE3`) which move from other to SSE: `other 23690 -> 23685`, `SSE 60 -> 65`. All other groups matched exactly.

**Top mnemonic discrepancy explanation:** Research listed overall `push` = 39724. Per-group top counts split that total because Zydis assigns some `push` forms to other ISA sets: `top group=integer mnemonic=push count=35014` and `top group=other mnemonic=push count=4710` (`35014 + 4710 = 39724`). Similarly, the mnemonic map is per group; a regression test covers the same mnemonic (`fisttp`) in SSE and other. All other expected overall tops matched the measured group-local values: integer add=132244, mov=103416, pop=27384, sub=11276, cmp=9677; x87 fld=27374, fmul=22887, fxch=20564, fstp=15340; control call=19481, ret=10801.

**Sweep performance:** thotd `inspect --histogram` wall time ~3.0s (`real 0m3.014s`, user ~3.0s) for 1,601,536 BEGTEXT bytes (measured on the final per-group-map build; an earlier build measured 2.851s, both ~3s). No hard limit was specified.

## TDD Records

- RED: wrote failing tests and added `x86/histogram.zig` test import; compile failed with `use of undeclared identifier 'Group'` (plus a Zig operator-spacing error fixed during GREEN setup).
- GREEN: implemented classifier/sweep and inspect wiring; all tests pass.
- During env-gated runs, two real defects were caught and fixed:
  1. `fisttp` has SSE3 and SSE3X87 forms; fixed classifier (SSE3 in SSE) and updated measured expectations (65/23685), with regression test `db 0c 24` vs `df 0c 24`.
  2. Mnemonic map keyed globally by mnemonic mixed groups (e.g. `push`, `fisttp`); fixed with per-group maps and updated expected group-local top counts.

## Verification

- Fresh-cache env-gated full suite (`PE_RECOMP_GAME`, `PE_RECOMP_ORACLE_EXE`): **198/198 pass** (147 root + 51 oracle); without env vars, 7 env-gated tests skip.
- Product build passes; `nm zig-out/bin/pe-recomp | grep -cwE 'cs_open|cs_disasm|cs_close'` = 0 (no Capstone in product).
- `inspect --histogram` output on thotd verified by grep for header, all six groups, top lines and first undecodable address.
- `inspect --histogram` refused fixture produces no histogram line and exits 1.

## Threat Mitigations

- T-02-13 (misreported code): header explicitly says `mode=linear-sweep includes-data`; counts are labelled as linear sweep, not function code.
- T-02-14a (DoS): every sweep step advances by at least one byte; success advances decode length, failure advances one; loop bounded by section byte length.
- No package manager installs performed.

## Deviations from Plan

- Test instruction bytes corrected where Zydis 4.1.1 rejected or decoded different forms than the plan text (table above).
- SSE count 65 and other count 23685 differ from the stale research expectation 60/23690 due to including SSE3 in SSE as specified by Open Question 4 and research A5.
- Options are parsed in any order to support both `--histogram <exe>` and `<exe> --histogram`.
- Per-group top maps implemented to keep group-local mnemonic counts correct.

## Known Stubs

None.

## Self-Check: PASSED

- Created file exists: `src/x86/histogram.zig`
- Modified files exist: `src/inspect.zig`, `src/main.zig`
- `src/x86/decode.zig` probe leftovers removed before commit
- Game-derived files never modified or committed
