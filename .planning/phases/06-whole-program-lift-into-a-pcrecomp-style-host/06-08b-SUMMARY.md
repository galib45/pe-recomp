---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 08b
subsystem: lift
status: complete
tags: [enter, fallback, declare, entry-guard, flag-kinds, runtime, thotd-scratch, D-18, D-19, D-20]

requires:
  - phase: 06-whole-program-lift-into-a-pcrecomp-style-host
    provides: "lift --all, units, traps and refusals (06-03, 06-04), runtime reports (06-06), thotd scratch and patch (06-08)"
provides:
  - "enter at nesting level 0 lifts (push ebp; ebp = esp; esp -= imm16); other levels refused by name (D-19)"
  - "lift --all: a function with any trap is a fallback (a declare in its unit, its reason in fallback.txt, a fallback manifest key); [fallback] functions config forces one (D-18)"
  - "entry guard accepts lazy flag kinds 1 to 8 through pe_recomp_entry_word, a port of recomp_eflags (D-20); kinds 0 and 9+ still trap"
  - "thotd scratch lift with the new output: 1636 fallback functions, 0 lifted traps, x87 cross-check, writer status and the undefined-symbol count (task 4)"
affects: [06-09 (title-screen run: needs game bodies for the 1636 fallback symbols), 06-11]

plan_head_before: 072f676
plan_head_after: 015cc56

actuals:
  tokens: 24898     # chars/4 over the realized diff, 072f676..015cc56 (99,594 chars, 12 files, 1070+/111-)
  tasks: 4
  commits: 3        # measured: git rev-list --count 072f676..HEAD (the SUMMARY is a docs commit after them)

key-files:
  created:
    - test/lift/kind_check.c
    - test/lift/kind_port.c
    - .planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-08b-SUMMARY.md
  modified:
    - src/lift/refuse.zig
    - src/lift/x86.zig
    - src/lift.zig
    - src/lift/whole.zig
    - src/lift/flags.zig
    - src/lift/profile_recomp32.zig
    - src/lift/corpus.zig
    - src/config/config.zig
    - runtime/pe_recomp_rt.c
    - test/lift/whole_host.c
  edited-untracked:
    - .planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-09-PLAN.md   # depends_on ["06-08b"], wave 10
    - .planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-11-PLAN.md   # wave 11

decisions:
  - "enter: level 0 only (D-19). The level is the second immediate; a missing level fails closed. A 66-prefixed enter is refused by name (added, not in the plan): the frame is 32-bit only."
  - "Fallback is decided after the last successful emission round of a function, before its body, tails and traps are recorded, so a fallback's traps never reach refusals.txt (D-18). A config-forced fallback returns before any build."
  - "The fallback reason is the first trap in VA order; the config reason is `config [fallback] functions`."
  - "The entry guard calls pe_recomp_entry_word for every kind and unpacks its word; kinds are masked to the low byte and checked (kind - 1) unsigned below 8 (D-20)."
  - "The port follows recomp_eflags, not recomp_cond, where they differ. FK_TEST carry: the port keeps cf_in, because a shift stores its carry there and the native shift agrees with the port; recomp_cond forces CF to 0. FK_FCOM: the port sets ZF, PF, CF as the recomp_cond FK_FCOM table does, and SF for less (so L, LE, G, GE follow the table); the table's S, NS, O and NO false, and its unordered LE and GE false, cannot be stated by any flag word, so they are the reported divergences."
  - "The helper lives in runtime/pe_recomp_rt.c, so the thotd build (which already compiles that file) needs no change. The file no longer includes recomp_types.h (it declares g_cur_func) and its two reports are weak, because test/lift/harness.c and whole_host.c define their own reports and link the helper."

metrics:
  duration: n/a
  completed: 2026-12-18
---

# Phase 6 Plan 08b: enter, fallback declares and the lazy flag kinds Summary

**`enter` (level 0) lifts; a function with any trap is a fallback, a declare the game defines; the entry guard reads lazy kinds 1 to 8 through a C port of `recomp_eflags`, checked against the native CPU and the pinned header. In the thotd scratch lift, 1636 of 4366 functions are fallbacks (1331 of them x87), 0 lifted functions trap, and the link needs 1636 game-supplied `sub_` bodies. The five renderer writers are fallbacks; `enter` did not unlock them.**

## Performance

- Tasks: 4 of 4 complete, no checkpoints. Task 4 wrote no code and built no game.
- Commits: `fbf22c5` (task 1), `7719b38` (task 2), `015cc56` (task 3), then this SUMMARY (docs).

## Test counts (observed; fresh caches; `zig build test --summary all`)

| State | `PE_RECOMP_RECOMP32_DIR` | passed | skipped | total |
|---|---|---|---|---|
| 072f676 (06-08 HEAD, baseline this session) | unset | 401 | 19 | 420 |
| 072f676 (baseline) | set | 409 | 11 | 420 |
| 015cc56 (after this plan) | unset | 410 | 21 | 431 |
| 015cc56 (after this plan) | set | 420 | 11 | 431 |

The two extra unset skips are the entry-guard checker and the lifted entry-kind check; both need the pinned header. Set runs use `PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32`. The set run includes the native oracle (131 cases, 34584 vectors, all agree).

## What was built

**Task 1, `enter` (fbf22c5).** `refuse.zig` drops `enter` from the table; `check` refuses a nonzero level with `enter with nesting level above 0 (not lifted)`. `x86.lowerEnter` emits `push ebp; ebp = esp; esp -= imm16` through the existing `pushValue`/`loadGpr` helpers. Two oracle fixtures, `enter_frame_0038` (`C8 38 00 00 C9 C3`) and `enter_zero`, agree with the native run on 264 vectors each.

**Task 2, fallback (7719b38).** In `emitOne`, after a successful round with traps, the function becomes `declare void @sub_<VA8>()` (via `profile.emitDeclare`, so the name is `sub_`, not `__wrap_`, in its defining unit). `whole.Fallback` records go to `fallback.txt` (sorted, written on every `--all` run). The manifest gains `fallback=<n>` after `traps`. `[fallback] functions` is parsed with the `[wrap]` duplicate rule, shifted by the rebase delta, and validated as function starts (`lift: config: <file>: fallback.functions: 0x... is not a function start found by analyze`). Dispatch and the funcs header still list every VA.

**Task 3, entry guard (015cc56).** `flags.emitEntryUnpack` loads the four lazy-tuple globals, calls `pe_recomp_entry_word(kind, a, b, cf)` and unpacks the six bits from its result. `kind & 255`, then `(low - 1)` unsigned at least 8 traps. The helper (`runtime/pe_recomp_rt.c`) is a port of `recomp_eflags` with `df = 0`.

**Task 4, thotd scratch lift (no code change).** Details below.

## Task 4: thotd scratch lift (`/home/galib/.cache/pe-recomp-p08/thotd-recomp`, read only; output `/home/galib/.cache/pe-recomp-p08b/lift-08b`)

Command: `pe-recomp lift work/thotd_nocd.exe --all --config config/pe-recomp.toml --out <out>` at HEAD 015cc56. Exit 0, 33.8 s.

| Measurement | Value |
|---|---|
| functions (manifest) | 4366 (lifted 2730, fallback 1636) |
| units | 11 |
| `traps=` (refusals.txt lines) | 0 (every trap is now in a fallback) |
| `fallback=` (manifest) | 1636, equal to `fallback.txt` line count |
| `refusals.txt` lines with `Phase 4 has no use site` | 0 |

**Fallback reasons (fallback.txt, first trap in VA order):** x87 (Phase 5) 1331; undecodable 82; segment register move 77; BCD 34; trap instruction 25; port I/O 20; system or segment 13; fs or gs 12; not in the Phase 4 set 9; far control transfer 8; rep prefix 5; interrupt flag 5; direct call to a non-start 4; 8/16-bit divide 2; 16-bit push 2; 16-bit address size 2; switch table outside code 1; jump target outside code 1; SSE or MMX 1; segment override ss 1; enter with nesting level above 0 1. The sum is 1636.

**x87 cross-check** (`analysis/x87_check.py`, read only, run on the 06-08 units and refusals.txt in the scratch copy): the 06-08 run had 1973 refusal lines, 1627 of them x87, on 1331 distinct functions. All 1331 are in `fallback.txt`. No x87 function is still defined. No x87 function is unaccounted for. Finding: none.

**Writers** (all in unit_0010): each is a fallback, a `declare` only, and its first remaining trap is x87, so lifting `enter` did not unlock any of them:

| VA | fallback | reason |
|---|---|---|
| 0x0058830D | yes | x87 (Phase 5) |
| 0x005894EC | yes | x87 (Phase 5) |
| 0x00589E40 | yes | x87 (Phase 5) |
| 0x0058AB88 | yes | x87 (Phase 5) |
| 0x0058B5AC | yes | x87 (Phase 5) |

Their call sites go through `__wrap_sub_<VA>` (the `[wrap]` list). The thotd `capture.c` defines `__wrap_sub_<VA>` with `WRAP(i, sub_<VA>)`, which calls `__real_sub_<VA>`; `build.zig` renames `__real_<writer>` to `<writer>` for that file on the Linux path, so `capture.o` needs `sub_<VA>` itself.

**Undefined symbols.** The 11 units, `recomp_dispatch.c` and `pe_recomp_rt.c` were compiled as separate objects (`zig cc -c -O2 -mcpu=baseline -w`, C files also with `-fno-sanitize=undefined`); `nm` gives 4401 undefined references, and 1654 of them are not defined by any of the 13 objects:

| Class | Count | Provided by |
|---|---|---|
| `sub_` (fallback bodies referenced by units and dispatch) | 1631 | the game (not written here) |
| `__wrap_sub_` (the five writers, referenced from dispatch) | 5 | thotd `capture.c` |
| host and libc (`g_eax`..`g_esp`, `g_cur_func`, `g_mem_base`, `recomp_lookup`, `recomp_lookup_manual`, `recomp_lookup_import`, `atexit`, `exit`, `fprintf`, `getenv`, `stderr`) | 18 | thotd host and libc |

The five writers' `sub_` bodies are needed by `capture.o` through the `__real_` rename (not compiled here). Total game-supplied `sub_` bodies for a link: **1636**, which is every fallback. Every lifted `sub_` reference resolves (0 unresolved). `pe_recomp_entry_word` resolves inside `rt.o`. The game was not linked, as the plan asks; the link result is this count.

**Patch:** `06-08-thotd.patch` sha256 unchanged (`06c062405a80a1574fe2803d30ac24314e0294c43b930a44e309a0593bc8d2ee`). `/home/galib/recomp-builds/thotd-recomp` `git status` is unchanged (` M build.zig` only).

## Oracle results

**Native check (`test/lift/kind_check.c`, `-mno-red-zone`, x86-64 inline asm).** 2089 tuples over operand grids for CMP, ADD, TEST (carry 0), BT, INC, DEC, the 8-bit narrow CMP and ADD, and TEST with carry 1 (a native `shl` supplies it). **0 native mismatches.** A condition the native op leaves undefined (BT's ZF/SF/OF/PF, and the OF of a shift) is not compared.

**Header check (`recomp_cond_cf` from the pinned header).** 66 divergences, all of two known kinds. They are pinned by name in `entry_guard` test:
- FK_TEST with carry 1 (56 lines): codes A, AE, B, BE. `recomp_cond` forces CF to 0 for TEST; the port keeps the carry, as `recomp_eflags` does, and the native shift agrees with the port. The header's own comment says a shift keeps its carry in `cf_in`. **Decision: the port follows `recomp_eflags`.**
- FK_FCOM (10 lines): S, NS, O and NO (the table gives S, NS, O, NO all false, which no flag state does), and unordered LE and GE (LE follows from ZF; GE is not L). The port sets ZF, PF, CF and SF for less as the table does, so L, LE, G and GE agree everywhere except unordered. **Decision: the flag model is kept; these codes cannot be expressed by a flag word.**
- INC and DEC: no divergence, because the reference is `recomp_cond_cf`, which takes the kept carry.

**Lifted check.** Sixteen lifted `setcc al; movzx eax, al; ret` functions (x86 codes 0 to 15), lifted with `--all`, were driven through the dispatch with 2880 vectors (kinds 1 to 8, 0x1801 and 0x1802, 18 tuples, 16 codes). Their eax matches `kind_port.c` (the port's word through the same predicates) on every vector. Kinds 0 and 9 each trap with exit 4 and `trap 0x0000000<k> entry flag kind`.

## Deviations from Plan

**1. Task 1.** The function-mode refusal row in `lift.zig` (`C8 00 00 00`) was updated too; the plan named only refuse.zig and corpus.zig. The plan's fixture `C8 38 00 00 C3` would leave esp unbalanced at `ret`, so the fixtures are `enter; leave; ret`. A 66-prefixed `enter` is refused by name (fail closed), which the plan does not list. The x86 test count went up by one (the test was split in two).

**2. Task 2.** Seven trap-body tests became fallback tests: the `lift --all` CLI test (refusals.txt is now empty, fallback.txt has the line), the refused-instruction unit test, the refusal-row loop, the x87 unit test, the CFG-refusal unit test, the refusals-list test, and the four-start jump test. The trap-run link test (host exits 4 on a trap) cannot be reached under `--all`, since the trapping function is now a fallback. It became "a fallback entry is a declare the game defines: the host calls the game's body through the dispatch", with a game-side body that sets eax. The runtime trap behaviour stays covered by the 06-06 trap-run test. The plan's `<small fixture exe>` placeholder was resolved to the test's own image, and the CLI run is the thotd scratch lift (Task 4). The `fallback` manifest key is after `traps`, which changes the 06-04 key-order note (the existing order test still passes). A config-forced fallback returns before any build.

**3. Task 3.** The plan puts the oracle in `oracle_test.zig`. The check is two test-only C programs instead (`test/lift/kind_check.c`, `test/lift/kind_port.c`), and `whole_host.c` takes optional kind and tuple fields and any dispatch VA. The native reference is x86-64 inline asm, not the 32-bit oracle, because this host is x86-64 Linux. The plan said the helper must link in the harnesses and the output folder; `runtime/pe_recomp_rt.c` is header-free with weak reports (the harnesses define their own), and the harness and whole-host link lines add it. Golden: the plan-05 unit (`whole_plan05_unit_len`) changed from 14135 to 14643 bytes, and its digest from `37de9b54a08f48f0dcef9e6019a125df72ee3199e6f2183580a2d39569046a6f` to `c469c174f07956b9718c47d832ea632330a7254efd245a27f81f3155bc8ac9f8`. The guard's entry block is the only change; the test was renamed to say so.

**4. Task 4.** The scratch lift wrote to its own directory; the 06-08 output in `src/recomp/ll` was not touched. The undefined-symbol count is from `nm` on the objects, not from a link, as the plan asks.

**5. Frontmatter.** 06-09 has `depends_on: ["06-08b"]` and `wave: 10`; 06-11 has `wave: 11`. Their other fields are unchanged. Both files were untracked when this plan started, so the edits are on disk and not in a commit. 06-08b's own frontmatter is unchanged (`wave: 9`).

## Known Stubs

None in pe-recomp. The thotd fallback functions are declares by design (1636), and their bodies come from the game.

## Threat Flags

None new. No game bytes are in the repo; `fallback.txt` holds VAs and reasons only. Scratch outputs (the 1.7 GB game copy and lift units) stay under `/home/galib/.cache`, gitignored in thotd, and the units were removed after the counts were taken.

## Open items (for the user, before plan 06-09)

1. **Game bodies for 1636 fallback functions (D-18 item 6).** A scratch link needs `sub_` for every fallback: 1631 from units and dispatch, plus the 5 writers from `capture.o`. Choose the mechanism (for example a generated weak-symbol file in thotd, which this plan does not write). Until then 06-09 cannot link a binary.
2. **The flag model vs `recomp_cond` (D-20).** The port follows `recomp_eflags` for FK_TEST carry, and the flag model for FK_FCOM. Confirm this is the intended semantics for the guest's compare paths.
3. **`enter` does not unlock the writers.** Each writer's first remaining trap is x87, so the title run will hit game bodies, not lifted writers, unless x87 lifting is pulled in (D-14).
4. **Coverage.** Lifted: 2730 of 4366 functions. A title run will go through 1636 game-supplied bodies.

## Self-Check

- [x] Commits `fbf22c5`, `7719b38`, `015cc56` exist (`git log 072f676..HEAD`).
- [x] Unset and set suites pass at 015cc56 (410/431 and 420/431, rc 0).
- [x] Golden hashes recorded with old and new values.
- [x] Fallback VAs, reasons and the manifest count agree (1636 in fallback.txt and in the manifest).
- [x] thotd tree not written; patch sha unchanged; no game linked.
- [x] Scratch units and objects removed; logs, fallback.txt, manifest and analysis kept under `/home/galib/.cache/pe-recomp-p08b`.
- [x] 06-09 and 06-11 frontmatter edited as asked; 06-09 was not run.
