# Phase 6 differences: old Python-lifted build against the pe-recomp build

| id | difference | class | change | plan | test |
|---|---|---|---|---|---|
| D1 | x87: old lifts it; new does not, the function runs from the old-C body (1331 functions) | generic | 7719b38 (fallback); x87 lifting open (Phase 5) | 03, 08b | src/lift/corpus.zig: "whole: an x87 instruction makes its function a fallback" |
| D2a | Function set: 4366 analyzed starts against 10,839 old dispatch entries | generic | 47f5b37, 9cc414e | 01, 04 | src/lift/corpus.zig: "whole: four starts, one whose first jump leaves the code" |
| D2b | Game seeds, including __longjmp 0x00579733 | game | thotd patch: config/pe-recomp.toml | 08, 09 | none: config data, exercised by the run |
| D3 | Indirect miss: was unreachable after report; now logs, eax = 0, continues | generic | d56fbde, 1281594 | 02, 06 | src/lift/corpus.zig: "interop: an unresolved indirect call logs its target"; "runtime: the first miss per target logs" |
| D4 | Resolve order: import check, manual, dispatch, import fallback | generic | f8442ea | 02 | profile_recomp32.zig "resolve: the import check comes first"; corpus "interop: an import call reaches its host shim" |
| D5a | Entry accepts lazy flag kinds 1-8 (was 8 only) | generic | 015cc56 | 08b | test "entry_guard" and kind_check.c/kind_port.c (06-08b SUMMARY) |
| D5b | Host sets g_flag_k = 8 before the first entry | game | thotd patch: src/linux/main.c | 08 | none: run only |
| D6 | DF is function-local and assumed clear across calls | generic | none (D-11, unchanged) | - | none: undecided, no run showed a need |
| D7 | setjmp landing pads: callers of __setjmp stay old C (0043E304, 00563440) | game | thotd patch: [fallback] functions | 09 | none: run only. A generic mechanism is Phase 9 |
| D8 | __longjmp shim declared for the old-C bodies | game | thotd patch: [output] extern_functions (mechanism 9cc414e) | 04, 09 | src/lift/corpus.zig: "whole: [output] extern_functions are declared" (mechanism) |
| D9 | Call trace hook | generic | ad5c1e2 | 06 | src/lift/corpus.zig: "whole: --trace-enter calls recomp_trace_enter once per entry" |
| D10a | Writer redirect mechanism | generic | 78803c6 | 05 | src/lift/corpus.zig: "whole: a wrapped start is called as __wrap_sub_" |
| D10b | The five renderer writers in the wrap list; build.zig Linux renames removed | game | thotd patch: config, build.zig | 08 | none: link and run only |
| D11 | g_alias_entry prologue not emitted | generic | none: no host reference (research) | - | none: nothing to test |
| D12 | cs: operands lower flat | generic | 0fe84b9 | 07 | src/lift/corpus.zig: "lift: a cs: memory operand lowers flat" |
| D13 | BCD, port I/O, far transfers, system instructions etc. refused: trap, then fallback | generic | 3ce98d2, 7719b38 | 03, 08b | src/lift/corpus.zig: "whole: each refusal row makes its function a fallback" |
| D13e | enter level 0 lifts | generic | fbf22c5 | 08b | x86.zig "x86: enter 8, 0 lowers to push ebp" |
| D14 | CD check patched into the input exe | game | unchanged from old build | - | none: same input |
| D15 | Data-in-code ranges excluded (same 4 ranges) | game | thotd patch: config [skip] | 08 | none: config data |
| D16 | A function that cannot be built no longer fails the module (trap stub) | generic | 9cc414e | 04 | src/lift/corpus.zig: "whole: a start outside the file-backed code" (06-04; now a fallback, 7719b38) |
| N1 | Whole-program output: units, dispatch C, funcs header, manifest | generic | 47f5b37, 9cc414e | 01, 04 | src/lift/corpus.zig: "whole: 401 starts give units of 400 and 1" |
| N2 | Mid-function entries in the dispatch table | generic | be02532 (after the SUMMARYs) | 09 | src/lift/corpus.zig: "whole: [output] extern_dispatch adds a mid-function VA" |
| N3 | Which mid-function entries, alias hosts and old-C bodies are used | game | thotd patch: scripts/pe_recomp_lift.py, pe_recomp_run.sh, build.zig, pipeline.c | 09 | none: run log only |
| N4 | Guest image span probed for reservability before output | generic | 39afa66 | 10 | src/lift.zig "lift refuses a busy guest span" |
| N5 | The tool is built PIE so its own image does not occupy 0x00400000 | generic | e7eba91 (after the 06-10 SUMMARY) | 10 | no dedicated test; the 0x00400000 lift tests exercise the probe |
| N6 | Stray read at 0x004C1681: host maps 64 KB at 0x00100000 (old build crashes too) | game | thotd patch: src/linux/main.c | 09 | none: 900 s attract run (06-09-RUN-LOG) |

## Later changes (2026-12-30, after this ledger)

The rows above describe the build at 5a9714a. Since then:

| id | change | class |
|---|---|---|
| D1 | Most x87 forms lift | generic |
| D7, D8 | setjmp/longjmp is now generic (`[setjmp]` config, 5d7e2ab); the game gives the two addresses and `[fallback] functions` is empty | generic mechanism, game addresses |
| N2, N3 | pe-recomp lifts mid-function entry bodies; the game script keeps alias-thunk hosts on old C (without this the game hung on a black screen) | generic / game |
| D13 | fs:, segment moves, les/lds, 16-bit push/pop, 8/16-bit divide, fprem and `int` traps added | generic |

Current counts: 4010 of 4171 functions from pe-recomp, 22 old-C bodies, 146 trap stubs. Criteria 1 and 2 remain open for the same reasons. Criterion 2 also needs `pe_recomp_setjmp.c` added to the game build.

## Suite record

At 5a9714a, gated (with the game): 441 passed, 1 skipped (recorded result, not rerun for this plan). No ungated count was recorded at that commit, so plan 06-11's both-suites truth is not met.

## Success criteria (open first)

INT-01 stays **Pending**: criteria 1 and 2 are open.

| criterion | text | result | proof or gap |
|---|---|---|---|
| 1 | One command lifts every analyzed function to .ll, with dispatch table, entry, and unknown instructions as logged traps | open | Output, dispatch and entry are tested (rows N1, D2a). But since D-18 (7719b38) a function with an unknown instruction is not lifted: it becomes a declare (1711 of 4366 in the run log), not a logged trap in lifted code. The criterion wording needs a user decision or lifter coverage. |
| 2 | thotd builds on these units in place of src/recomp/gen, host unchanged beyond build wiring, title screen on Linux | open | Title and play: 06-09-RUN-LOG. But the build still needs the old lifter output (1480 bodies), has 278 trap stubs, and main.c changed (g_flag_k = 8, 0x00100000 page). The patch is not applied to thotd-recomp. |
| 3 | Every difference recorded as generic or game, generic ones made in pe-recomp | proven | This ledger. Generic rows without a test state why (D6, D11, N5). Proof is for differences found so far; the runs did not cover a full play-through. |
| 4 | Dispatch misses are logged with their target VA | proven | Tests "interop: an unresolved indirect call logs its target" and "runtime: the first miss per target logs its target and caller". Not observed in the game: runs ended by timeout so no exit summary was seen, and the cross-check against analyze lists (plan 06-09) was not done. |
