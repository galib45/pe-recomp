---
phase: 06-whole-program-lift-into-a-pcrecomp-style-host
plan: 08b
type: execute
wave: 9
depends_on: ["06-08"]
files_modified:
  - src/lift/refuse.zig
  - src/lift/x86.zig
  - src/lift/flags.zig
  - src/lift/lift.zig
  - src/lift/whole.zig
  - src/lift/emit.zig
  - src/lift/corpus.zig
  - src/config/config.zig
  - runtime/pe_recomp_rt.c
  - src/oracle_test.zig
  - .planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-08b-SUMMARY.md
autonomous: true
requirements: [INT-01]
estimate:
  tokens: 150000        # uncalibrated: estimate-calibration was not available (D-17)
  raw_tokens: 150000
  tasks: 4
  confidence: low
must_haves:
  truths:
    - "`enter imm16, 0` (opcode C8, nesting level 0) is lifted for recomp32: push ebp; ebp = esp; esp -= imm16. A nonzero nesting level stays a named refusal"
    - "Under `lift --all`, a function that would contain any trap (any refusal, including x87) is not lifted. Its body is replaced by a `declare void @sub_XXXXXXXX()` in the unit that would have held it, and its VA and reason go to fallback.txt"
    - "A function can also be forced into fallback by `[fallback] functions` in the config; it gets the reason `config [fallback] functions`"
    - "Functions that are not in fallback keep their trap-stub and refusals.txt output; the only change in their units is the entry-kind guard (see the next truth)"
    - "The entry-kind guard accepts kinds 1 to 8 (after masking the low byte) and computes the six status flags from the lazy tuple as recomp_types.h does, so a branch after a kind 1 to 7 entry gives the same answer as recomp_cond. Kind 0 and kinds above 8 still trap"
    - "Every new behaviour is checked against the native oracle: an enter fixture, a per-kind branch fixture for kinds 1 to 8 (including narrow kinds), and a fallback fixture"
    - "The Linux-only build wiring and the 06-08 patch (sha256 06c062405a80a1574fe2803d30ac24314e0294c43b930a44e309a0593bc8d2ee) are unchanged. Nothing is written to /home/galib/recomp-builds/thotd-recomp"
    - "Plan 06-09 depends on this plan (its depends_on becomes [06-08b]); this plan does not edit 06-09-PLAN.md"
  artifacts:
    - path: "src/lift/x86.zig"
      provides: "lowerEnter for level 0, next to lowerLeave"
    - path: "src/lift/refuse.zig"
      provides: "enter removed from the refusal table; nonzero nesting level refused by name"
    - path: "src/lift/flags.zig"
      provides: "entry guard for kinds 1 to 8 and the call to the entry flag word"
    - path: "runtime/pe_recomp_rt.c"
      provides: "pe_recomp_entry_word, a C port of recomp_eflags (recomp_types.h:691-750) with the FK_FCOM table of recomp_cond"
    - path: "src/lift/lift.zig"
      provides: "fallback decision and declare emission under --all, and the [fallback] config read"
    - path: "fallback.txt (output directory)"
      provides: "sorted VA and reason per fallback function, written on every --all run (empty when there are none)"
  key_links:
    - from: "src/lift/lift.zig fallback decision"
      to: "the dispatch table and funcs header"
      via: "fallback VAs stay in the dispatch and header lists, so the name resolves to the game-supplied sub_XXXXXXXX"
    - from: "src/lift/flags.zig entry guard"
      to: "runtime/pe_recomp_rt.c pe_recomp_entry_word"
      via: "the entry block calls the word helper for every lazy kind; the unpack loop is unchanged"
---

<objective>
Three generic lifter changes that the renderer writers and the x87 functions need before the title-screen run (plan 06-09), chosen by the user as the hybrid approach: lift the frame setup that the writers start with, let functions that cannot be lifted become game-supplied declarations, and accept the lazy flag kinds that old C functions pass on entry.

Purpose: 06-08 showed the title run would stop at the first renderer writer (`enter` at 0x0058830D and four others, refused as "Phase 4 has no use site"), and 1627 of 1973 traps are x87. The user's decision is the hybrid: `enter` is lifted; a function with any trap is handed to the game as a declaration; the entry guard accepts every lazy kind so old C can call into lifted code.

Decisions carried by this plan (recorded in 06-PLANNING-DECISIONS.md as D-18, D-19, D-20):
- D-18: fallback is a declare, not a trap body. It is decided by the lifter's own refusals plus an optional config list. Output: `fallback.txt`, a manifest count, and the same name in the dispatch table.
- D-19: `enter` is lifted for nesting level 0 only. Level 1 to 31 stays refused by name. Other level values are refused too, since the byte is a count of frame pointers the old C would have copied.
- D-20: the entry guard ports pcrecomp's flag semantics (recomp_eflags and the recomp_cond FK_FCOM table). It does not invent a new model.

Scope note for the user: this plan does not edit 06-09-PLAN.md. Its frontmatter still reads depends_on ["06-08"] and wave 9. The orchestrator must change it to depends_on ["06-08b"] and wave 10 (06-11 then moves to wave 11). Editing it is outside this plan's write scope.

Open risk the user should read before 06-09: a fallback function is a declaration, so a scratch thotd build links only if the game defines every fallback symbol. Task 4 measures how many. Plan 06-09 cannot run a binary until that is settled (see Task 4 and the summary's open items).
</objective>

<execution_context>
@/home/galib/.config/opencode/gsd-core/workflows/execute-plan.md
@/home/galib/.config/opencode/gsd-core/templates/summary.md
</execution_context>

<context>
@.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-PLANNING-DECISIONS.md
@.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-RESEARCH.md
@.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-08-SUMMARY.md
@.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-06-SUMMARY.md
@/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32/recomp_types.h

Source facts this plan relies on (read them before editing):
- src/lift/refuse.zig: the `classes` table (line 28) refuses `enter` with "Phase 4 has no use site". `check` runs before any handler, so `enter` must leave the table for a handler to see it. Test rows at refuse.zig (the `C8 00 00 00` row) and corpus.zig:2104 name the old reason and must change.
- src/lift/x86.zig: `lowerInsn` dispatches by mnemonic (`push` at 203, `pushfd` at 246, `leave` at 274, then `refuseBare`). `pushValue` (792), `loadGpr`, `writeReg`, `retImmediate` (507) and `lowerLeave` are the helpers to reuse. The test at x86.zig:963 refuses `enter 8,0` and must change.
- src/lift/flags.zig: `emitEntryUnpack` (around line 125) unpacks `@g_flag_a` into six allocas and checks `@g_flag_k == 8` (line 151). `kind_eflags = 8` (line 38). The test at flags.zig:304 asserts that any kind but 8 traps and must change.
- recomp_types.h: `recomp_eflags` (691-750) gives the six flags from (kind, a, b, cf_in, df); `recomp_cond` (531-614) gives a condition; `FK_KIND`/`FK_SHIFT` (520-522) split the kind word; the FK_FCOM table is at 545-562.
- src/lift/whole.zig: `writeManifest` (125) writes keys in a fixed order; `writeDispatchC` (99) and `writeFuncsH` (114) list every VA; `writeRefusals` (71) lists traps. `writeAtomic` (lift.zig:244) writes output files.
- src/lift.zig: `liftAll` (243), `emitModuleWhole` (~540), the trap rounds in `emitModuleMode` (~600-680), and `ShiftedConfig` (736) which shifts config VAs by the rebase delta. `firstUnknownWrap` (whole.zig:49) and `wrapList` (config.zig:178) are the patterns for the new fallback list.
- src/config/config.zig: `[wrap] functions` is parsed at line 147. `[fallback] functions` follows the same pattern, with duplicates as an error.
</context>

<tasks>

<task type="auto">
  <name>Task 1: Lift `enter` for nesting level 0 (D-19)</name>
  <files>src/lift/refuse.zig, src/lift/x86.zig, src/lift/corpus.zig</files>
  <read_first>
    - src/lift/refuse.zig lines 1-60 (the classes table) and 110-205 (check and its tests)
    - src/lift/x86.zig lines 153-280 (lowerInsn) and 790-810 (pushValue, popValue), and lowerLeave
    - src/lift/x86.zig 500-520 (retImmediate, the immediate read to reuse)
    - src/lift/corpus.zig lines 30-60 (the fixture table) and 2090-2120 (the refusal rows)
    - recomp_types.h 1540-1560 (RECOMP_ENTER order, for the frame setup context only)
  </read_first>
  <action>
Remove `enter` from the refusal table in refuse.zig (the row at line 28). Add a nesting check to `check`, before the class loop: when the mnemonic is `enter` and its second immediate (Zydis operand 1, the nesting level) is not 0, return the new reason `enter with nesting level above 0 (not lifted)`. Use the immediate read that `retImmediate` uses. Level 0 falls through to the handler.

In x86.zig `lowerInsn`, add an `enter` branch before `refuseBare`, next to `leave`. Put the logic in a `lowerEnter` helper next to `lowerLeave`. It has the Intel SDM order: push ebp (use `pushValue` with the current ebp), then ebp = esp (the value after the push), then esp = esp - imm16 with 32-bit wraparound. The immediate imm16 is Zydis operand 0. If the level is not 0 when the handler runs, return an internal error, because `check` should have refused it first. Do not change flags: enter writes no status flag.

Update the tests. In refuse.zig, the `C8 00 00 00` row moves out of the refusal rows. Add a row `C8 10 00 01` that expects the new nesting reason, and a row `C8 38 00 00` that expects null (not refused). In x86.zig, the test at line 963 that refuses `enter 8,0` becomes: enter 8,1 refused with the nesting reason; enter 8,0 lifted. Remove the corpus.zig row at line 2104 (`C8 00 00 00`), or change it to the nesting row.

Add two oracle fixtures to corpus.zig (the fixture table at lines 30-60, flag_mask 0 because enter writes no flag): `enter_frame_0038` with bytes `C8 38 00 00 C3` and `enter_zero` with bytes `C8 00 00 00 C3`. The native oracle checks esp, ebp and the stored return slot. Per D-19 the level-1 case has no oracle fixture, because it is refused.

Do not change the lifted output of any other instruction. The only expected change in existing units is for functions that contain `enter`.
  </action>
  <verify>
    <automated>cd /home/galib/recomp-builds/pe-recomp && zig build test 2>&1 | tail -n 5</automated>
    <automated>cd /home/galib/recomp-builds/pe-recomp && PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32 zig build test 2>&1 | tail -n 5</automated>
  </verify>
  <done>`enter 0x38,0` and `enter 0x0,0` lift and pass the oracle fixtures; `enter` with a nonzero level is refused by the nesting reason; the test totals are recorded in the SUMMARY with the PE_RECOMP_RECOMP32_DIR value used. Baseline: 06-08 recorded 401 passed, 19 skipped (unset) and 409 passed, 11 skipped (set).</done>
</task>

<task type="auto">
  <name>Task 2: Per-function fallback under `lift --all` (D-18)</name>
  <files>src/lift/lift.zig, src/lift/whole.zig, src/lift/emit.zig, src/config/config.zig, src/lift/corpus.zig</files>
  <read_first>
    - src/lift.zig lines 240-335 (liftAll: units, the wrap check, the trap collection, writing the outputs) and 520-690 (emitModuleWhole and the trap rounds)
    - src/lift/whole.zig lines 40-160 (writeRefusals, writeDispatchC, writeFuncsH, writeManifest, the key order)
    - src/config/config.zig lines 140-200 (the [wrap] parse, wrapList)
    - src/lift/emit.zig lines 100-145 (emitTrapStub, the stub pattern for a function body)
    - 06-04-SUMMARY.md (trap-stub behaviour that must stay unchanged) and 06-03-SUMMARY.md (per-instruction traps)
  </read_first>
  <action>
Decide fallback per function under `lift --all`. For each function in ascending VA order, emit its body into a buffer of its own, not into the unit writer. Count its per-instruction traps from the trap rounds. If it has at least one trap, or its VA is in the config list, discard the buffer. Instead write `declare void @sub_XXXXXXXX()` (the name the function would have had) into the unit, at the position the function would have occupied. Record the VA and its reason in a fallback list. A function that is not in fallback is appended to the unit as today, byte for byte.

The reason is the config reason `config [fallback] functions` when the VA is listed. Otherwise it is the reason of the first trap in VA order. A non-trap failure (a whole-function failure in 06-04) stays a trap-stub, not a fallback. Its behaviour does not change.

Traps of fallback functions are not written to refusals.txt. Their reasons are in fallback.txt. Traps of lifted functions are written as today. So refusals.txt and the manifest `traps` count cover lifted functions only.

Dispatch C and the funcs header still list every VA, including fallback VAs. The dispatch table must still resolve a fallback VA to its `sub_` name, which the game defines. The unit's `declare` and the header's extern declaration then agree.

Write `fallback.txt` on every `--all` run, with writeAtomic, one line per fallback function: `0x<VA8> <reason>`, sorted by VA. An empty fallback list writes an empty file. Add the key `fallback` to the manifest, after `traps`, with the count. The manifest key order changes in this one place, and the 06-04 order rule is updated to match.

Add the config table `[fallback] functions = [...]` in config.zig, after `[wrap]`. It is a VA list in the input's coordinates, parsed with the same duplicate rule as `wrapList` (a repeated VA is an error). In lift.zig, shift it by the rebase delta into `ShiftedConfig`, and check that each VA is a function start, with the `firstUnknownWrap` pattern. Any other table key stays an unknown-key error.

Tests in corpus.zig. (a) An x87 function (`D9 C0 C3`, `fld st0; ret`) becomes a `declare void @sub_<VA8>()` line, has no `pe_recomp_trap` in its unit body, is in fallback.txt with the x87 reason, and is still in the dispatch table. (b) A function with no refusal is byte-identical to its output before this change. (c) A function listed in `[fallback] functions` becomes a declare with the config reason. (d) fallback.txt is sorted and the manifest count matches. (e) A config VA that is not a function start is a config error with the key named.
  </action>
  <verify>
    <automated>cd /home/galib/recomp-builds/pe-recomp && zig build test 2>&1 | tail -n 5</automated>
    <automated>cd /home/galib/recomp-builds/pe-recomp && zig build && ./zig-out/bin/pe-recomp lift <small fixture exe from the corpus tests> --all --out <scratch>/fallback-fixture && cat <scratch>/fallback-fixture/fallback.txt</automated>
  </verify>
  <done>The fallback fixtures pass; a clean function's unit lines are byte-identical; fallback.txt and the manifest count are written; the dispatch table still lists the fallback VA. The `<small fixture exe>` placeholder is replaced with the corpus test image path the test used, and the path is recorded in the SUMMARY.</done>
</task>

<task type="auto">
  <name>Task 3: Accept all lazy flag kinds on entry (D-20)</name>
  <files>src/lift/flags.zig, runtime/pe_recomp_rt.c, src/lift/corpus.zig, src/oracle_test.zig</files>
  <read_first>
    - recomp_types.h 491-614 (FK_* kinds, FK_NARROW/FK_KIND/FK_SHIFT, recomp_cond, including the FK_FCOM table at 545-562)
    - recomp_types.h 691-750 (recomp_eflags, the port source) and 651-673 (recomp_flags_pack, recomp_parity8)
    - src/lift/flags.zig 120-180 (emitEntryUnpack) and 300-330 (its tests)
    - runtime/pe_recomp_rt.c (the generic runtime, D-09) and src/oracle_test.zig (how the native harness compiles and links; check whether it compiles runtime/pe_recomp_rt.c, because the entry helper must link there too)
  </read_first>
  <action>
Change the entry guard. Mask the kind word's low byte: k = kind & 0xFF. Accept k in 1..8. Kind 0 (FK_NONE) and k above 8 branch to the existing trap block, as before. Kind 0 stays a trap (D-04); this plan does not change it. Read the shift from the kind word's bits 8 and up, as recomp_types.h does (FK_SHIFT).

Replace the per-bit read of `@g_flag_a` with a call to a new runtime function `i32 pe_recomp_entry_word(i32 kind, i32 a, i32 b, i32 cf)`, which returns the EFLAGS word. The entry block then unpacks the six bits with the existing loop. For kind 8 the helper returns a & (CF, PF, AF, ZF, SF, OF bits) | 0x202, which gives the same six bits as the present unpack.

Write `pe_recomp_entry_word` in runtime/pe_recomp_rt.c as a C port of recomp_eflags (recomp_types.h:691-750). Use df = 0 and do not return DF. Keep the formulas and the narrow shift handling (PF from the low byte at `shift`, AF from bit sh+4). Two intentional differences, both recorded in the SUMMARY:
- For FK_FCOM, recomp_eflags gives only CF. The helper sets ZF, PF and CF as the recomp_cond table at 545-562 encodes them (less: CF; equal: ZF; greater: none; unordered: ZF, PF and CF). This keeps a later branch consistent with recomp_cond.
- For FK_TEST, recomp_eflags keeps cf_in, and recomp_cond forces CF to 0. The helper follows recomp_eflags, because the header's storage rule (test and logic clear the stored carry; a shift leaves its bit there) makes cf_in the right value. The fixture in step (c) below decides this. If the native oracle disagrees with the helper, stop and report it; do not guess.

Check the link first. If src/oracle_test.zig does not compile runtime/pe_recomp_rt.c, add it to the oracle's C build. The helper must link in the function-mode harness as well as in whole-mode output.

Re-record the golden hashes in corpus.zig (the byte-identity tests of 06-05 and 06-06). The entry block of every unit changes, so those hashes change. Record the old and new hash in the SUMMARY with the reason. The test that asserts the trap block for a non-8 kind (flags.zig:304) is rewritten: kinds 1 to 8 pass the guard, and kinds 0 and 9 trap.

Oracle fixtures. Write a driver in oracle_test.zig that sets g_flag_k, g_flag_a, g_flag_b and g_flag_cf, calls one lifted function that returns the result of a condition, and compares it with recomp_cond for each of the 16 condition codes. Cases: kind 1 (CMP, with a<b signed and unsigned pairs); kind 2 (ADD, with carry and overflow); kind 3 (TEST, with cf_in 0 and cf_in 1); kind 4 (BT, with bit b set and clear); kind 5 (FCOM, with -1, 0, 1 and 2); kind 6 (INC and kind 7 DEC, with cf_in set, to check that CF is preserved); kind 8 (EFLAGS word); and one narrow kind (kind 1 | 24 << 8, to test the PF shift).
  </action>
  <verify>
    <automated>cd /home/galib/recomp-builds/pe-recomp && zig build test 2>&1 | tail -n 5</automated>
    <automated>cd /home/galib/recomp-builds/pe-recomp && PE_RECOMP_RECOMP32_DIR=/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/recomp32 zig build test 2>&1 | tail -n 5</automated>
  </verify>
  <done>Every kind 1 to 8 case agrees with the native oracle for all 16 condition codes, or the disagreement is reported with its VA-free case description. Kind 0 and 9 still trap. The golden hashes are re-recorded with old and new values in the SUMMARY.</done>
</task>

<task type="auto">
  <name>Task 4: Verify the thotd lift with the new output (no thotd write, no build of the game)</name>
  <files>.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-08b-SUMMARY.md</files>
  <read_first>
    - 06-08-SUMMARY.md (the scratch path and its refusal counts: 1973 traps, 1627 x87, 13 enter)
    - 06-08-thotd.patch (its sha256 must not change)
  </read_first>
  <action>
Work only in the scratch copy /home/galib/.cache/pe-recomp-p08/thotd-recomp and the scratch output folder. Do not write to /home/galib/recomp-builds/thotd-recomp, and do not change the phase's patch.

Build pe-recomp at this plan's HEAD (`zig build`). Run `lift work/thotd_nocd.exe --all --config config/pe-recomp.toml --out <scratch>/lift-08b` in the scratch copy. Record the exit status and time.

Check the output and record each count in the SUMMARY with its command:
1. fallback.txt exists. Record the count and the reason histogram.
2. Every function whose trap in the 06-08 refusals.txt was x87 is either in fallback.txt or was lifted. Record the counts of each. The x87 functions that are not in fallback.txt are a finding, not a pass.
3. The five writers (0x0058830D, 0x005894EC, 0x00589E40, 0x0058AB88, 0x0058B5AC): record whether each is lifted or in fallback, and its reason if it is in fallback. Do not assume it is x87; record what the lift says.
4. refusals.txt has no line with the reason `Phase 4 has no use site`.
5. The manifest has the `fallback` key with the same count as fallback.txt.
6. The 06-08 patch is unchanged: sha256sum of 06-08-thotd.patch must equal 06c062405a80a1574fe2803d30ac24314e0294c43b930a44e309a0593bc8d2ee.
7. Count the undefined `sub_` symbols that the fallback declares would leave to the link: `nm -u` on the units' objects, or grep the declares that are not in the fallback's own unit. Record the count. Do not try to link the game build. The link needs the game to define every fallback function, and that is the open item for the user (see Open items in the SUMMARY). A link failure is the expected result of this task, not a failure of it.

Do not run the game, do not start Xvfb, and do not run frame capture. Plan 06-09 is the run.
  </action>
  <verify>
    <automated>test -s "<scratch>/lift-08b/fallback.txt" && grep -c '^0x' "<scratch>/lift-08b/fallback.txt"</automated>
    <automated>sha256sum "<phase dir>/06-08-thotd.patch" | grep -q 06c062405a80a1574fe2803d30ac24314e0294c43b930a44e309a0593bc8d2ee && echo patch-unchanged</automated>
  </verify>
  <done>The lift run's exit status, fallback count, x87 cross-check, writer status, refusals and manifest checks, and the undefined-symbol count are recorded in the SUMMARY. The patch is unchanged. No thotd tree, game file or frame is written into the repo.</done>
</task>

</tasks>

<threat_model>
## Trust Boundaries

| Boundary | Description |
|----------|-------------|
| old C function -> lifted entry | the flag kind and operands come from C code and must not be misread |
| lifter output -> game build | a declared function must be defined by the game; a missing one is a link error, not a silent fallback |
| fallback list -> reviewer | fallback must never hide a trap; it has to be listed |

## STRIDE Threat Register

| Threat ID | Category | Component | Severity | Disposition | Mitigation Plan |
|-----------|----------|-----------|----------|-------------|-----------------|
| T-06-24 | Tampering | entry flag helper (wrong flag from a lazy kind) | high | mitigate | Task 3 oracle fixtures for kinds 1 to 8, all 16 condition codes, narrow shifts, and FK_TEST with cf_in 1; any disagreement stops the plan |
| T-06-25 | Repudiation | fallback hides a trap | high | mitigate | fallback.txt written on every --all run; manifest count; a fallback function is never silent; task 2 fixture checks the list |
| T-06-26 | Tampering | `enter` lifted with a wrong frame | medium | mitigate | Task 1 oracle fixtures compare esp, ebp and the stored slot with the native run |
| T-06-27 | Information disclosure | fallback.txt and the summary | low | mitigate | VAs and reasons only; no game bytes or frames in the phase folder |
| T-06-SC | Tampering | package installs | low | accept | No package installs in this plan (reserved ID, kept in every plan) |
</threat_model>

<verification>
- `zig build test` passes at HEAD, with PE_RECOMP_RECOMP32_DIR unset and set (same value recorded as 06-07 and 06-08). Totals are compared with the 06-08 baseline (401/19 unset, 409/11 set), and any change is explained.
- The lift fixture of task 2 shows fallback.txt with the x87 function and the manifest count.
- The thotd scratch run (task 4) has fallback.txt, the cross-check, the writer status, and the undefined-symbol count recorded.
- The 06-08 patch sha256 is unchanged; `git -C /home/galib/recomp-builds/thotd-recomp status --short` is the same as before this plan (only the user's ` M build.zig`).
</verification>

<success_criteria>
- `enter` level 0 lifts and matches the oracle; levels other than 0 are refused by name.
- Under `lift --all`, a function with any trap is a declared fallback, listed in fallback.txt and counted in the manifest; non-fallback functions are unchanged.
- Entry kinds 1 to 8 are accepted and match recomp_cond on the oracle; kinds 0 and above 8 still trap.
- thotd's scratch lift shows fallback.txt with the x87 functions, and the writer status is recorded.
- The 06-09 dependency is stated (06-09 depends on 06-08b) for the orchestrator to apply.
</success_criteria>

<output>
Create `.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-08b-SUMMARY.md` when done. It holds: the test totals, the golden hash change, the FK_TEST and FK_FCOM divergences found, the fallback counts, the writer status, the undefined-symbol count, and the open items for the user.
</output>
