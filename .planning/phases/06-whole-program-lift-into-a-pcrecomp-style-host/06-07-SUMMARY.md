---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 07
subsystem: lift
status: complete
tags: [segment-override, cs, flat-memory, refusal, corpus, native-oracle, zig]

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "refusal table and per-instruction traps (06-03); whole-mode output (06-01, 06-04)"
provides:
  - "cs: memory operands lift as flat memory, the same guest address as the unprefixed form"
  - "corpus case cs_override_flat, checked against the native oracle on 264 vectors"
  - "Recorded host check: the Linux host defines no CS base (plan 06-07 Task 1 gate, passed)"
affects: [06-08 (thotd integration: the cs: refusals in the title-screen path are lifted), 06-09, 06-10]

plan_head_before: cddb783
plan_head_after: 0fe84b9

actuals:
  tokens: 3073     # chars/4 over the realized diff (12,294 chars, cddb783..0fe84b9, source and tests only)
  tasks: 2
  commits: 1       # 0fe84b9 (Task 2); Task 1 changed no code, and this SUMMARY is a docs commit after it

key-files:
  created: []
  modified:
    - src/lift/refuse.zig
    - src/lift/x86.zig
    - src/lift/corpus.zig
    - src/lift.zig

key-decisions:
  - "The cs: refusal is removed for every cs-prefixed form, not only memory operands. A cs prefix changes no address in flat memory, and the Linux host's CS base is 0, so a prefix on a non-memory form is a no-op. reason_cs is gone."
  - "ss: stays refused (reason_ss). No check was run for SS, so it is not changed here (plan decision D-08)."
  - "fs: and gs: stay refused (Phase 9 TEB)."
  - "x86.zig needed no lowering change. resolve() and effectiveAddress() never read a segment, so the flat path already is the cs: path. The change there is a comment that states the rule."

patterns-established:
  - "A host check for a lifting decision is recorded in the SUMMARY with its exact command output, before the decision is coded."

requirements-completed: []

coverage:
  - id: D1
    description: "Task 1 gate: the Linux host defines no g_cs_base and no CS_BASE"
    verification:
      - kind: check
        ref: "Task 1 outputs below (grep against the thotd tree, read only)"
        status: pass
  - id: D2
    description: "A cs: memory operand lowers to the same flat address as the unprefixed form, and its lifted body matches it apart from instruction comments"
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#lift: a cs: memory operand lowers flat to the same address as the unprefixed form, with no CS base"
        status: pass
  - id: D3
    description: "No g_cs_base or CS_BASE reference in the lifted IR"
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#lift: a cs: memory operand lowers flat to the same address as the unprefixed form, with no CS base"
        status: pass
  - id: D4
    description: "cs_override_flat agrees with the native oracle on 264 vectors"
    verification:
      - kind: integration
        ref: "src/lift/corpus.zig#lift corpus: mov_eax_imm32 matches native oracle (all 129 cases, 34,056 vectors, including cs_override_flat)"
        status: pass
  - id: D5
    description: "ss: still refuses with reason_ss"
    verification:
      - kind: unit
        ref: "src/lift/corpus.zig#lift: ss: memory operand still refuses with reason_ss; src/lift/refuse.zig#refuse: the forms the lift covers are not refused"
        status: pass
  - id: D6
    description: "The function-mode refusal list names ss: in place of cs:"
    verification:
      - kind: unit
        ref: "src/lift.zig#lift refuses each form in the refusal list by name with its reason, exits 1 and writes no file"
        status: pass

duration: n/a
completed: 2026-12-17
---

# Phase 6 Plan 07: flat lowering of `cs:` memory operands Summary

**`cs:` memory operands lift as flat guest memory, after a host check showed the Linux build defines no CS base; `ss:`, `fs:` and `gs:` stay refused, and the lifted `cs:` form agrees with the native CPU on 264 vectors.**

## Performance

- Tasks: 2 of 2 complete, no checkpoints. Task 1 is the gate; it passed, so Task 2 ran.
- Commits: 0fe84b9 (Task 2). This SUMMARY is a separate docs commit.

## Task 1: host check for a CS base (gate, passed)

The research (Q6) said `g_cs_base` is defined by `host_lite.c`. It is not: `host_lite.c` does not mention it. The three checks, run read-only against `/home/galib/recomp-builds/thotd-recomp`:

**Check 1** `grep -rln 'g_cs_base' <thotd>/src/linux <thotd>/third_party/pcrecomp/runtime/win32hle`

```
(no output)
exit=1 (no match)
```

**Check 2** `grep -rln 'g_cs_base' <thotd>/third_party/pcrecomp/runtime`

```
third_party/pcrecomp/runtime/recomp32/recomp_types.h
third_party/pcrecomp/runtime/native32/native32.c
third_party/pcrecomp/runtime/native32/ntposix.c
third_party/pcrecomp/runtime/native32/vxd32.c
third_party/pcrecomp/runtime/dos32/dos32.c
```

`recomp_types.h` is the declaration (`extern RECOMP_HOSTDATA uint32_t g_es_base, g_cs_base;`). The other four are the native32, ntposix and dos32 runtimes that the plan names, plus `vxd32.c`, which the plan did not name. None of them is in the Linux build.

**Check 3** `grep -rn 'CS_BASE' <thotd>/src/linux <thotd>/third_party/pcrecomp/runtime/win32hle`

```
(no output)
exit=1 (no match)
```

**Verify line** `grep -rln 'g_cs_base' <thotd>/src/linux <thotd>/third_party/pcrecomp/runtime/win32hle | wc -l` → `0`.

**Which sources the Linux build compiles.** Both Linux builds take the win32hle sources and `src/linux`, and neither compiles `native32`, `ntposix`, `dos32` or `vxd32`:
- `CMakeLists.txt`, the non-WIN32 branch: `file(GLOB HLE_SOURCES "${PCRECOMP}/runtime/win32hle/*.c")` plus the `SDL_HOST_SOURCES` list from `src/linux`.
- `build.zig`, `linux_src` and `listC(... "runtime/win32hle")`.

So the Linux host defines no CS base, and the flat lowering is correct on that host. Gate result: **pass**.

## What was built (Task 2)

- **`refuse.zig`.** The `cs:` refusal (`reason_cs`) is removed. A `cs:` prefix changes no address in flat memory, so the check is removed for every `cs:` form, memory or not (see Deviations, item 2). `ss:` stays refused (`reason_ss`).
- **`x86.zig`.** No lowering change. `resolve()` and `effectiveAddress()` never read a segment, so the flat path is the `cs:` path. A comment on `effectiveAddress` states the rule and names plan 06-07.
- **`corpus.zig`.** New `segment_cases` table with `cs_override_flat` (`2E 8B 05 10 20 40 00 C3`, `mov eax, cs:[0x00402010]`; mask `mask_arith`), appended to `cases`. The all-cases oracle test runs it on 264 vectors. The refusal row for `cs:` is removed, and the `ss:` row stays.
- **New tests.** `lift: a cs: memory operand lowers flat to the same address as the unprefixed form, with no CS base` (IR of the `cs:` form matches the bare form apart from `; 0x` comments, contains `getelementptr i8, ptr %mem`, and has no `g_cs_base` or `CS_BASE`). `lift: ss: memory operand still refuses with reason_ss`.
- **`refuse.zig` test rows.** `cs:` moves from the refused rows to the "covered" test, which now checks `cs:[eax]` and `cs:[0x00402010]` lift. `ss:` is asserted against `reason_ss`.

## Test-first record

Tests were changed first (RED), then the refusal was removed (GREEN).

- RED (`cache-p07-red`, unset): 5 failures, all on the `cs:` refusal: `refuse: the forms the lift covers are not refused`, `mov_eax_imm32 matches native oracle`, `lifted corpus output has no poison-generating keyword...`, `two runs give byte-identical module text and object file`, and the new `cs:` IR test.
- GREEN, first run: 1 failure in `src/lift.zig`'s function-mode refusal list, which still had a `cs:` row (`lift.zig:978`). That row was replaced with an `ss:` row (see Deviations, item 3). The next runs were green.

## Observed counts

Zig 0.17.1, fresh caches under `/home/galib/.cache/pe-recomp-p07`.

| Run | Passed | Skipped | Total | Exit |
|---|---|---|---|---|
| Base cddb783, `PE_RECOMP_RECOMP32_DIR` unset | 399 | 19 | 418 | 0 |
| Base cddb783, `PE_RECOMP_RECOMP32_DIR` set | 407 | 11 | 418 | 0 |
| **After Task 2 (0fe84b9), unset** | **401** | **19** | **420** | **0** |
| **After Task 2 (0fe84b9), set** | **409** | **11** | **420** | **0** |

The base counts equal the 06-06 SUMMARY's figures, so the baseline is unchanged. The two new tests are ungated, so they pass in both runs. The skip count is unchanged.

Oracle line, both runs: `lift corpus: 129 cases, 34056 vectors, harness and native oracle agree` (129 × 264 = 34,056).

## Verification

| Check | Result |
|---|---|
| `zig build test --summary all`, unset and set | exit 0 both (table above) |
| `grep -c 'g_cs_base' src/lift/x86.zig` | 0 (HEAD 0, expected 0) |
| `grep -c 'reason_cs' src/lift/refuse.zig` | 0 (HEAD 2, expected ≤ 1) |
| Task 1 checks | recorded above, with output |
| `cs_override_flat` vs the native oracle | agrees on all 264 vectors (in the 129-case run) |
| `thotd-recomp` written by this plan | no. Read only. Its `build.zig` mtime is 2026-12-15 12:44, before this plan, and it shows modified in git from before this plan |

## Deviations from Plan

**1. Task 1: the research premise was wrong, and the check was run instead.** The research said `host_lite.c` defines `g_cs_base`. It does not. The gate was run on the tree as it is. Check 2 also lists `vxd32.c`, which the plan did not name. It is a Windows 9x runtime and is not in the Linux build, so the gate result does not change.

**2. Scope of the `cs:` removal (judgment, not the plan's wording).** The plan says "for memory operands with a cs segment prefix". The refusal is removed for every `cs:`-prefixed form. A `cs:` prefix on a non-memory form (for example a branch hint) changes no address in flat memory, so keeping the refusal there would only refuse a no-op. The plan's key link ("`reason_cs` is removed from the refused set") is met by removing the constant. If the user wants the narrow version (memory only), it is a one-line change in `refuse.zig`.

**3. `src/lift.zig` changed (not in `files_modified`).** `src/lift.zig:978` has a function-mode refusal-list row for `cs:`, which the plan did not list. It was replaced with the `ss:` row (`0x36 0x8B 0x00`, "segment override ss is not supported yet") so the list still covers a segment refusal.

**4. `src/lift/x86.zig` has no lowering change.** The plan's "treat the cs prefix as flat" is already true, because the memory path never reads a segment. The file gets a comment only.

**5. `corpus.zig` changed beyond the case.** The refusal row for `cs:` is removed; the `cs_override_flat` case is in a new `segment_cases` table, appended to `cases`; and two tests are added (the IR test and the `ss:` test). The case count goes from 128 to 129, which is inside `extra_slot0 = 144`.

**6. Test count.** Each run gains two tests (401 vs 399 unset, 409 vs 407 set). The `cs:` refusal rows in `corpus.zig`, `refuse.zig` and `lift.zig` were removed or changed, and none was replaced by a test that asserts a `cs:` refusal. The refusal coverage that remains is for `ss:` (kept in all three places). The `cs:` coverage moved to the lifting tests: the IR test, the `cs_override_flat` oracle case, and the `refuse.zig` "covered forms" rows.

**7. Not measured.** The effect on the thotd image (`refusals.txt` trap count, the 265 estimated functions) was not measured. The plan does not require it, and plan 06-08 will show it in the game build.

## Known limits

- `ss:` is still a trap (3 functions by the research estimate). That is the plan's decision. No check was run for SS.
- `fs:` and `gs:` are still traps (Phase 9 TEB).
- The IR test compares the lowered bodies apart from `; 0x` instruction comments. A difference only in those comments is not checked.

## Threat Flags

None new. The change lowers a `cs:` access to the same address the unprefixed form uses. T-06-15 (wrong address if the CS base were non-zero) is handled by the Task 1 gate: the Linux build defines no CS base, and the corpus compares the lifted read with the native CPU. T-06-16 (`ss:` lowered without a check) is handled: `ss:` is unchanged and still refused.

## Self-Check

- [x] Commit `0fe84b9` exists on `gsd/phase-4-integer-flag-and-control-flow-lifting` (`git log --oneline -1` printed it).
- [x] Full suite green, unset (401/420) and set (409/420), exit 0 both.
- [x] `grep -c g_cs_base src/lift/x86.zig` = 0; `grep -c reason_cs src/lift/refuse.zig` = 0.
- [x] Task 1 gate outputs recorded above.
- [x] `thotd-recomp` not written by this plan.
- [x] `.planning/state.json` and `.planning/ROADMAP.md` not staged or committed.

## Self-Check: PASSED
