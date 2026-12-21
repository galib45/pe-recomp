# Phase 6: Whole-program lift into a pcrecomp-style host (thotd-recomp integration) - Research

**Researched:** 2026-12-17
**Domain:** static recompilation integration: pe-recomp's recomp32 `.ll` output against thotd-recomp's win32hle host (pcrecomp runtime)
**Confidence:** HIGH for the host contract and the build wiring (read from source this session); MEDIUM for the function-set and refusal census (linear-sweep estimate, not the CFG lifter); LOW for whether the title screen runs (not attempted; this is the phase's own test).

<user_constraints>
## User Constraints (from the orchestrator's brief; no CONTEXT.md exists for this phase)

### Locked Decisions
- x87 lifting (Phase 5) is NOT a prerequisite. x87-containing functions are stubbed as logged traps; the title-screen run decides which x87 functions need real lifting.
- Game-specific pieces stay in thotd-recomp: CD-check patch, Watcom setjmp/longjmp handling, renderer-writer redirects, SDL host.
- The Phase 4 lifter accepts only the FK_EFLAGS entry kind; other entry kinds trap. Determine which entry kinds thotd functions use.
- Only write 06-RESEARCH.md. Do not modify source code in either repository.

### the agent's Discretion
- How to split the work into units, how to name the generic host symbols, and how the trap policy is shaped are open. This research recommends options; the planner chooses.

### Deferred Ideas (OUT OF SCOPE)
- x87 lifting (Phase 5); per-function oracle (Phase 7); Win32 shims (Phase 8); calling conventions and SEH frames (Phase 9); split build (Phase 10); pert runtime (Phase 11).

</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| INT-01 | A game project built on pcrecomp's recomp32 host interface (first: thotd-recomp) builds and runs on pe-recomp's whole-program output in place of its old lifter's output; differences are sorted into generic toolkit changes and game-specific changes | Host contract (§Host Contract), build wiring (§thotd Build Wiring), refusal and trap census (§Function Set and Refusal Census), validation (§Validation Architecture) |
</phase_requirements>

## Summary

Phase 6 is a gap-closing integration, not a new lifter feature. The recomp32 IR profile (`src/lift/profile_recomp32.zig`) already matches the names and types of pcrecomp's `recomp_types.h` (Phase 4 plan 09 proved that by a string test and a header compile). What is missing is everything around the profile: a whole-program emitter, a dispatch/entry writer, the host's full indirect-call resolution order, trap lowering for refused instructions, and the thotd-side build wiring that compiles `.ll` units instead of the Python lifter's C in `src/recomp/gen/`.

Four findings decide the phase's shape:

1. **Import calls would break at the first IAT call.** Imports are bound to synthetic shim VAs at `0x7F000000` (`host_lite.c:260`). The header's resolve chain checks `recomp_is_import` first and then `recomp_lookup_import` (`recomp_types.h:1335`). pe-recomp's `emitLookup` calls only `recomp_lookup` (`profile_recomp32.zig:182-194`), which searches only the dispatch table (`host_lite.c:247-254`). Every IAT call would be "unresolved". This is a generic pe-recomp change.
2. **The first host-to-guest call traps.** `hle_call_guest` calls the entry without writing `g_flag_k` (`host_lite.c:401-412`). `g_flag_k` starts at 0 (FK_NONE), and pe-recomp's entry check branches to `llvm.trap` unless the kind is 8 (`flags.zig:141-145`). After the first lifted call or return publishes 8 (`flags.zig:181`), it stays 8. So only the very first host call is affected, and `src/linux/main.c:151` can set `g_flag_k = 8` before it. No pcrecomp change is needed.
3. **Refusals are whole-module failures, and the refusal list is wide.** `emitModuleBody` propagates the first refusal (`lift.zig:430-442`, `emit.zig:118-120`). The refusal table names x87, `int`, `hlt`, `ud2`, port I/O, `cli`/`sti`, `retf`, `cpuid`/`rdtsc`, BCD, `enter`, `cs:`/`ss:` overrides and fs/gs (`refuse.zig:19-31`, `reason_cs`, `reason_fs_gs`). Criterion 1 requires these to become logged traps.
4. **x87 reaches the renderer.** A linear sweep estimates 1,334 of 4,365 analyzed functions contain x87 (about 30%). The five polygon writers that thotd's capture wrappers hook (`0x0058830D`, `0x005894EC`, `0x00589E40`, `0x0058AB88`, `0x0058B5AC`, from `src/linux/capture.c:38-42`) all contain x87 in the sweep. A logged trap there likely stops the title screen. This is the phase's main risk and the first thing the title-screen run will show.

**Primary recommendation:** Build the integration in a scratch copy of thotd-recomp (AGENTS.md hard rule 3 forbids a full Recompile on the user's tree without asking). First make the generic pe-recomp changes (whole-program emitter, full resolve chain, per-function trap lowering, flat `cs:` lowering, writer rename option, trace hook option), then wire thotd's build to `.ll` units with `zig cc -c`, and run the title screen under Xvfb with a recovered replay script. Log every difference as generic or game-specific as it appears.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Decode, CFG, IR emission of guest code | pe-recomp (`src/lift/*`) | — | Generic: needs only the PE and x86 |
| Recomp32 ABI (registers, flags, `g_mem_base`, ret address) | pe-recomp profile (`profile_recomp32.zig`) | pcrecomp `recomp_types.h` (pinned, read-only) | The IR must match the header; the header is the contract |
| Indirect-call resolution (dispatch, imports, manual overrides) | Host runtime (`host_lite.c`, `recomp_types.h`) | pe-recomp emits the calls | Import VAs and the shim registry live in win32hle |
| Dispatch table, `recomp_entry_va`, `recomp_funcs.h` | pe-recomp (generated) | — | Generated per build; consumed by host and `src/common/trace.c` |
| Win32 shims, SDL, renderer writers, CD patch, Watcom setjmp | thotd-recomp (`src/linux`, `src/common`, `scripts/lifter/patch_nocd.py`) | — | Game-specific (user constraint) |
| Build wiring (`.ll` to objects, rename of writer calls, flags) | thotd-recomp `build.zig` (lines 146-161) | pe-recomp CLI | The launcher runs `zig build recomp` (`src/launcher/pipeline.c:575-594`) |
| Lift invocation | thotd-recomp launcher pipeline (`pipeline.c:627-630`) | — | Replaces `scan_missing.py` and `run_lift.py` |

## Host Contract: recomp32 (pcrecomp, read this session)

Host files used by thotd's Linux build (`build.zig:19-37`, `build.zig:125-141`): `src/linux/*.c`, `src/common/*.c`, and all of `third_party/pcrecomp/runtime/win32hle/*.c` except the `*_selftest.c` files. `image_loader.c` and `recomp_trace.c` are Windows-only in `build.zig`, and `src/linux/calltrace.c` replaces `recomp_trace.c` on Linux (`CMakeLists.txt:196`).

### Symbols the lifted code uses, and where each is defined

| Symbol | Type / shape | Declared (header) | Defined (Linux host) | pe-recomp status |
|---|---|---|---|---|
| `g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp` | `uint32_t` | `recomp_types.h:51`, `:59` | `host_lite.c:29` | emitted as `@g_<reg> = external global i32` (`profile_recomp32.zig:45-47`) |
| `g_mem_base` | `ptrdiff_t` | `recomp_types.h:220` | `host_lite.c:53` (based mode set by `guest_mem.c:179`) | `i64` (`profile_recomp32.zig:17`, `:48`) |
| `g_flag_k, g_flag_a, g_flag_b, g_flag_cf` | `uint32_t`, `RECOMP_WEAK` | `recomp_types.h:92` | weak definition in every TU that includes the header | `i32` (`profile_recomp32.zig:49-52`) |
| `g_cur_func` | `uint32_t` | `recomp_types.h:1283` | `host_lite.c:54` | `i32` (`profile_recomp32.zig:53`) |
| `g_backedges` | `uint32_t`, `RECOMP_WEAK` | `recomp_types.h:1609` | weak in header | `i32` (`profile_recomp32.zig:54`) |
| `recomp_yield_hook` | `void (*)(void)`, `RECOMP_WEAK` | `recomp_types.h:1608` | set by `host_lite.c` constructor (`hle_yield` path) | `ptr` (`profile_recomp32.zig:55`) |
| `recomp_lookup(uint32_t)` | `recomp_func_t` | `recomp_types.h:1313` | `host_lite.c:247` (dispatch table only) | `declare ptr` (`profile_recomp32.zig:56`) |
| `recomp_lookup_manual(uint32_t)` | `recomp_func_t` | `recomp_types.h:1314` | `host_lite.c:256` (returns NULL) | **not emitted** |
| `recomp_lookup_import(uint32_t)` | `recomp_func_t` | `recomp_types.h:1315` | `host_lite.c:362` | **not emitted** |
| `recomp_is_import` | `int (*)(uint32_t)`, `RECOMP_WEAK` | `recomp_types.h` (resolve section, ~1333-1335) | set by `host_lite.c:361` constructor | **not emitted** |
| `recomp_dispatch_table[]`, `recomp_dispatch_count` | `{uint32_t, recomp_func_t}[]`, `uint32_t` | `recomp_types.h:103-110` | generated (old: `src/recomp/gen/recomp_dispatch.c`) | **not emitted** |
| `recomp_entry_va` | `const uint32_t` | `src/linux/main.c:34` (extern) | generated | **not emitted** |
| `pe_recomp_unresolved(uint32_t)` | `void`, never returns | none | **no definition anywhere in the tree** | declared (`profile_recomp32.zig:57`), must be defined |
| `RECOMP_RETADDR` (dummy return address) | `0xDEAD0000u` | `recomp_types.h:1356-1357` | n/a | matched (`profile_recomp32.zig:20`) |
| `RECOMP_YIELD_EVERY` | `0x10000u` | `recomp_types.h:1610-1611` | n/a | matched (`profile_recomp32.zig:23`) |
| `recomp_trace_enter(uint32_t)` | `void`, only in `RECOMP_TRACE` builds | `recomp_types.h:1550-1553` (`RECOMP_ENTER` macro) | `src/linux/calltrace.c:32` | **not emitted** (needed for `--calltrace`) |
| `recomp_funcs.h` | C header with `void sub_XXXXXXXX(void);` | included by `src/common/trace.c:16` | generated (old: `recomp_funcs.h` from `run_lift.py:write_merged`) | **not emitted** (needed to compile `trace.c`) |

Thotd host symbols the generated code does not need but the lifter header names: `thotd_watcom_longjmp` (`run_lift.py:write_merged` declares it in `recomp_funcs.h`). The generated header must accept a game-supplied declaration list, because pe-recomp does not know about game overrides.

### Calling convention and register model

- Every lifted function is `void sub_<VA8>(void)` (`profile_recomp32.zig:62-66`). All registers pass through the globals. Arguments to guest functions are on the guest stack; `hle_call_guest` pushes them (`host_lite.c:401-411`). No calling-convention decision is needed (OD-3, Phase 9).
- A direct call publishes registers and flags, pushes `RECOMP_RETADDR`, calls, and reloads registers and flags (`profile_recomp32.zig:171-178`). A callee's `ret` publishes the same way (`:146-150`). `g_cur_func` is restored after each call (`:124-128`).
- Indirect calls: resolve first, then push, publish, call, reload (`profile_recomp32.zig:199-206`). This matches the header's `RECOMP_ICALL` order (`recomp_types.h:1471-1494`).

### Memory model

- Linux is based mode: `g_mem_base` is the base of a 4 GB reservation, and a guest address is `ADDR(va) = va + g_mem_base` (`recomp_types.h:233`). The PE image is mapped at its own VA inside that reservation (`pe_loader.c:76-100`: `hle_vm_reserve(image_base, span)`, then the sections are copied to `hle_ptr(base + ...)`). Guest VA `0x00400000` therefore needs no rebase. pe-recomp's `--base 0x00400000` (or `[image] base`) gives delta 0, so `image.exe` is not written (`lift.zig:210`, `image_written`).
- pe-recomp computes the same address: `%mem = inttoptr(g_mem_base)` at entry, and a guest access is `getelementptr i8, ptr %mem, i64 zext(va)` (`profile_recomp32.zig:85-86`, `:138-141`). This is the same formula.
- `win32hle` uses `MAP_FIXED_NOREPLACE` for the fixed reservation only when `RECOMP_MEM_BASE` is defined (`guest_mem.c:163-178`, read this session). thotd's build does not define it, so `g_mem_base` is whatever the kernel returns, and the lifted code reads it at entry, so nothing in the IR assumes a fixed address.

### Dispatch and resolve contract

- The header's resolve order (`recomp_types.h:1334-1349`, `recomp_resolve`): `recomp_is_import` (then `recomp_lookup_import`), then `recomp_lookup_manual`, then `recomp_lookup`, then `recomp_lookup_import` as the fallback. `recomp_lookup` is a binary search over `recomp_dispatch_table` (`host_lite.c:247-254`), so the table must be sorted ascending by VA and unique.
- `hle_call_guest` (`host_lite.c:401-411`) uses `recomp_lookup`, then `recomp_lookup_import`, and calls `hle_fatal("no lifted function at ...")` if neither matches.
- An unresolved indirect call in the header logs `ICALL: unresolved VA 0x... from 0x...` and continues with `eax = 0` (`recomp_types.h:1490-1493`). pe-recomp emits `call pe_recomp_unresolved(target)` followed by `unreachable` (`profile_recomp32.zig:219-222`). If the host returns, that is undefined behaviour. See Pitfall P3 and Open Question Q2.

## Entry Kinds (answer to the orchestrator's question)

Kinds are the `FK_*` enum in `recomp_types.h:493-512`: `FK_NONE = 0`, `FK_CMP = 1`, `FK_ADD = 2`, `FK_TEST = 3`, `FK_BT = 4`, `FK_FCOM = 5`, `FK_INC = 6`, `FK_DEC = 7`, `FK_EFLAGS = 8`. pe-recomp's `kind_eflags: i64 = 8` (`flags.zig:38`) matches `FK_EFLAGS`.

Which kinds reach a lifted function's entry in the new build:

| Caller | Kind in `g_flag_k` at entry | Source |
|---|---|---|
| Lifted code (pe-recomp output) | 8 | Every direct call, indirect call, tail jump and `ret` publishes 8 (`flags.zig:181`, called from `profile_recomp32.zig:146-178`) |
| Host, `hle_call_guest`, before any lifted code has run | 0 (FK_NONE) | `g_flag_k` is never written by the host: grep of `win32hle` and `src/` finds no write outside the header (checked this session) |
| Host, `hle_call_guest`, after any lifted publish | 8 | Same as the first row, after the first publish |
| Pcrecomp generated C (old build only) | 1 to 8, lazy kinds | The old build's `RECOMP_FLAGS_OUT` publishes the lazy triple (`recomp_types.h:93`, `:1520-1524`); removed in the new build |

**Conclusion:** the new build sees kinds 0 and 8. Kind 0 occurs once, at the first host-to-guest entry (`src/linux/main.c:151`). Lazy kinds 1 to 7 disappear with the old generator. Phase 4 STATE.md entries (lines 111, 131) and the 04-09 open items (`04-09-SUMMARY.md` items 1-3) already name this.

**Fix options (planner decides):**
- (a) Thotd host: set `g_flag_k = 8;` (and `g_flag_a = 0;` if desired) immediately before `hle_call_guest(recomp_entry_va, ...)` at `src/linux/main.c:151`. Game-side, no pcrecomp change, one line. Recommended, subject to the title-screen run confirming it.
- (b) pe-recomp: accept FK_NONE at entry and treat the flags as clear. Generic and documents the host contract. Changes a Phase 4 decision (`flags.zig:121-123`).

## Function Set and Refusal Census

Measured this session with the built `zig-out/bin/pe-recomp` (commit state as of `ae61eee`) and the thotd image `work/thotd_nocd.exe` (ImageBase `0x00400000`, entry `0x0057ABF2`, both confirmed with `pefile` and with `pe-recomp inspect`).

| Measurement | Value | Source |
|---|---|---|
| `analyze`, no config | `functions=3261`, `rejected=45000`, `tables=162` | `analyze` on work image (scratch output) |
| thotd seeds (2,481 from `seeds.py` `EXE_SEEDS`) + 4 data-in-code skip ranges (from `exe_tools.find_data_in_code`) | `functions=4365`, `unresolved=1141`, `indirect_pending=1310`, `tail_calls=117`, `undecodable=97`, `excluded_overlap=1220` | `analyze --config` (config in scratchpad `thotd.toml`) |
| Unresolved indirect sites by reason | memory operand 751, import slot (IAT) 371, unclassified 17, register 2 | `analyze` `unresolved` lines |
| `size=0` functions in analyze output | 813 of 4,365 | `analyze` output. The lifter walks the CFG from each start and does not use `size`, so this does not block the lift; noted for the planner |
| Old pcrecomp catalog (`work/exe.functions.json`) | 10,669 entries | read with Python `json` |
| Old generated dispatch count | 10,839 | `src/recomp/gen/recomp_dispatch.c:10848` (grep only) |
| Explanation of the 6,474-entry gap | labels counted as functions, unrelocated byte-scan junk, raw E8/E9 targets | `STATE.md:106` (Phase 03 follow-up) |

**Refusal census, estimate.** A linear sweep was run over all 4,365 functions with Capstone 5.0.7 (thotd `.venv`), each function from its start to the next start (cap 0x4000). It counts functions containing each refusal class. This over-counts data-in-code and under-counts forms that the CFG reaches only through unusual control flow. Treat it as an order of magnitude; the real census requires a whole-program lift run.

| Class (refuse.zig reason) | Functions (estimate) | Notes |
|---|---|---|
| clean | 2,646 | no refused class found in the sweep |
| x87 ("x87 (Phase 5)", `refuse.zig:19`) | **1,334** (1,272 have x87 as their only class) | the largest class; includes the five writers |
| `cs:` override ("segment override cs is not supported yet", `reason_cs`) | 265 | flat memory; generic lowering fix (G6) |
| port I/O (`in`, `out`, `ins*`, `outs*`) | 75 | likely trap or data misdecode; check on the run |
| BCD (`aaa`, `daa`, `aam`, ...) | 40 | Phase 4 set excludes BCD |
| `int`/`int3`/`into`/`hlt`/`ud2` ("trap instruction (Phase 6)", `refuse.zig:21`) | 36 | this phase's trap lowering (G10) |
| system/segment (`bound`, `arpl`, `les`, `lds`, ...) | 30 | |
| `enter` ("Phase 4 has no use site") | 19 | |
| fs/gs ("fs or gs segment (Phase 9 TEB)", `reason_fs_gs`) | 15 | includes `__setjmp` at `0x005796F4` (`analyze` clue=call, size=63) |
| `rep` on non-string | 13 | |
| far `ret`/`iret` ("far control transfer") | 10 | |
| `cli`/`sti` ("interrupt flag") | 9 | |
| `ss:` override | 3 | |
| MMX/SSE | 1 | SSE count is small (Phase 2: 65 instructions) |
| `lock` prefix | 1 | |

**Specific functions relevant to the game (estimate from the sweep):**
- Polygon writers `0x0058830D`, `0x005894EC`, `0x00589E40`, `0x0058AB88`, `0x0058B5AC`: each contains `enter` and x87. A disassembly of `0x0058830D` shows 8 x87 mnemonics in its first 120 bytes (`pe-recomp disasm`).
- The Watcom `__setjmp` at `0x005796F4` contains `fs:` (fs/gs refusal). The `__longjmp` at `0x00579733` (catalog entry in `work/exe.functions.json`, and the target of `jmp` in the Watcom code path) does not appear in the `analyze` output with the thotd seeds. The sweep shows the setjmp's size of 63 ends exactly at `0x00579733`. Add `0x00579733` to the seeds (Pitfall P6).
- The entry `0x0057ABF2` contains a `cs:` override in the sweep (and a possibly misdecoded port I/O form). Check when lifting.
- The Phase 4 sweep of the first 80 functions (`04-05-SUMMARY.md` "Sweep result") found 30 refusals: 8 `cs:` calls, 15 shift forms (now lifted by plan 06), 6 x87, 1 `rep scasb`. Shifts are now lifted; the others match this census.

## thotd-recomp Build Wiring: exact points to change

### Build (`build.zig`, Linux branch, `zig build recomp`)

| Line(s) | Current | Change for Phase 6 |
|---|---|---|
| 17 | `writers = { sub_0058830D, sub_005894EC, sub_00589E40, sub_0058AB88, sub_0058B5AC }` | stays (game-specific renderer writers) |
| 29-31 | Windows-only `image_loader.c`, `recomp_trace.c` | none for Linux |
| 78-79 | include paths include `src/recomp/gen` | keep: `recomp_funcs.h` and the generated header live there |
| 83-85 | `gen_flags = { "-w", "-fwrapv" }`, `-O0` when `-Dgen-opt=false` | map to `zig cc -c -O2` (or `-O0`) for `.ll` units; `-fwrapv` does not apply to IR |
| 86 | `renames` list of `-D<writer>=__wrap_<writer>` | cannot be applied to `.ll`; replaced by a pe-recomp rename option (G7), see below |
| 126 | Linux writer renames `-D<w>=__wrap_<w>` | same as above |
| 137-140 | `capture.c` gets `-D__real_<w>=<w>` | keep as is (C file) |
| 146-161 | lists `src/recomp/gen/*.c` (excluding `recomp_part.c`), splits by whether the file defines a writer, and calls `rm.addCSourceFiles` | **replace the `.ll` side**: for each `*.ll` unit, run `zig cc -c` and add the object (below) |
| 158-159 | warns when no generated C is found | warn when no `.ll` units or dispatch C are found |

Verified API (Zig 0.17.1 std at `/usr/lib/zig/std`): `Build.addSystemCommand(argv)` returns `*Step.Run` (`Build.zig:743`); `Step.Run.addFileArg` (`Build/Step/Run.zig:355`); `Step.Run.addOutputFileArg(sub_path)` returns a `LazyPath` (`Build/Step/Run.zig:297`); `Module.addObjectFile(LazyPath)` (`Build/Module.zig:448`); the `Graph.zig_exe` field (`Build.zig:75-81`, so `b.graph.zig_exe` is the path to the running zig).

Illustrative wiring (not compiled here; the planner verifies):

```zig
// Source: std/Build.zig:743, Build/Step/Run.zig:297, 355, Build/Module.zig:448 (zig 0.17.1)
for (ll_units) |ll| {
    const cc = b.addSystemCommand(&.{ b.graph.zig_exe, "cc", "-c", opt_flag, "-w" });
    cc.addFileArg(b.path(ll));
    const obj = cc.addOutputFileArg(b.fmt("{s}.o", .{std.fs.path.stem(ll)}));
    rm.addObjectFile(obj);
}
```

`zig cc -c -O2 -Wno-override-module` on a `.ll` is the form the Phase 4 sweep used (`04-05-SUMMARY.md`). pe-recomp does not emit a `target triple` line (checked: `corpus.zig:1003`, `:1558-1567`), so the flag should be unneeded; keep it only if the first compile shows the warning.

**Linking `--wrap`:** zig build has no `--wrap` (the comment at `build.zig:117-119`). Writer redirection must therefore be done at emission (G7), not by a linker flag.

### Generated files (replacement for `src/recomp/gen`)

- `recomp_dispatch.c` (or a `.ll` global with the same layout; see Architecture Patterns) must define `recomp_dispatch_table`, `recomp_dispatch_count` and `recomp_entry_va`, matching `recomp_types.h:103-110` and `src/linux/main.c:34`.
- `recomp_funcs.h`: `#pragma once`, the `void sub_XXXXXXXX(void);` list, `extern const uint32_t recomp_entry_va;`, and a game-supplied declarations list (`thotd_watcom_longjmp`). The old writer, in `run_lift.py:write_merged` lines 171-196, is the reference.

### Host (`src/linux/main.c`)

- Line 34: `extern const uint32_t recomp_entry_va;` (stays).
- Line 151: `hle_call_guest(recomp_entry_va, 2, args);`. Set `g_flag_k = 8;` before this line (fix option (a) above).
- A definition of `pe_recomp_unresolved(uint32_t)` is needed. It must log `pe_recomp_unresolved: target 0x%08X from g_cur_func 0x%08X` and either return (matching the header) or exit (matching Phase 4's harness). Decision in Open Question Q2. Put the generic implementation in a pe-recomp C runtime file, not in thotd, if it is generic.
- `src/common/trace.c:16` includes `recomp_funcs.h`. The header must exist and must compile.
- `src/common/watcom_setjmp.c:53` reads `g_eax`/`g_edx`; `watcom_setjmp.c:1-30` relies on `RECOMP_EH_FRAME` landing pads that `eh_host.c` provides. pe-recomp emits no landing pads (Phase 9). This is the Watcom setjmp problem, see Open Question Q3.

### Launcher and lift invocation

- `src/launcher/pipeline.c:627` runs `scan_missing.py` (rewrites `seeds.py`), `:630` runs `run_lift.py`. Both are replaced by one `pe-recomp` invocation with a config file (seeds, skip ranges, base).
- `scripts/lifter/seeds.py` (`EXE_SEEDS`, 2,481 entries) becomes `[seeds] functions` in a TOML config (config.zig:111-115 reads `seeds.functions`). Scratch copy generated this session: `scratchpad/thotd.toml`.
- `scripts/lifter/exe_tools.py` `find_data_in_code` (4 ranges) becomes `[skip] ranges` (config.zig:116-120).
- `scripts/lifter/patch_nocd.py` stays (CD check, game-specific).
- `CMakeLists.txt:284-322` compiles `src/recomp/gen` as C for the CMake Linux/Android build. Out of scope for Phase 6 (the launcher builds with zig); note it for Phase 10.

## pe-recomp Today: what exists, what emits recomp32, what is missing

| Piece | State | Location |
|---|---|---|
| CLI: `inspect`, `disasm`, `analyze`, `lift` | exist | `src/main.zig:25-30` |
| `analyze <exe> [--config]` prints `0x... size=N clue=C` lines and counts | exists, with config seeds, skip ranges, entry points | `src/analyze.zig:178-216`, `src/config/config.zig:105-137` |
| `lift <exe> --function <VA> [--base] [--config] [--out]` | exists, **one function, a straight-line `mov imm` + `ret` tracer only** | `src/lift.zig:20` (usage), `:334` (`--function is required`) |
| Multi-function emitter `emitModule(vas, starts, switches)` | exists, used by the corpus runner | `src/lift.zig:394-412`, `emitModuleBody` `:414-452` |
| Output profile recomp32 (externs, entry, exit, call, icall, tail, switch, back-edge) | exists, Phase 4 tested | `src/lift/profile_recomp32.zig` |
| `--base` (RT-01 rebase; default `0x10000000`) | exists | `src/lift.zig:26` (`default_base`), `parseArgs` |
| Config `[image] base`, `[seeds] functions`, `[skip] ranges`, `[stubs] names`, `[code] allow_writable_executable`, `[entry] points` | parsed | `src/config/config.zig:105-137` |
| `[stubs] names` | **parsed but unused by lift or analyze**. Readers: `config.zig` and `inspect.zig:297-303` only (grep this session) | — |
| Whole-program lift command (every analyzed function to units, dispatch, header) | **missing** | — |
| Dispatch table, `recomp_entry_va`, `recomp_funcs.h` writer | **missing** | — |
| Per-function refusal to trap | **missing**: refusal aborts the module | `emit.zig:118-120`, `lift.zig:430-442` |
| Resolve chain with imports | **missing**: `recomp_lookup` only | `profile_recomp32.zig:182-194` |
| `pe_recomp_unresolved` definition | **missing** (declared in IR only) | `profile_recomp32.zig:57` |
| Trace hook (`recomp_trace_enter`) | **missing** | — |
| Writer rename option | **missing** | — |
| Override table (VA to host symbol) | **missing** (`[stubs]` is not wired) | — |
| Flat `cs:`/`ss:` segment lowering | **missing** (refused) | `refuse.zig` (`reason_cs`, `reason_ss`) |

Tail and direct callees feed `tails` (`emit.zig:32-37`), and `emitModuleBody` declares every tail or direct callee not in `vas` (`lift.zig:444-451`). So splitting one lift into several units is structurally supported. Each unit gets its own prelude (`profile.emitPrelude`, `lift.zig:425`).

## Known Divergences Between the Old (Python-lifted) and New Builds

Each row is a difference a Phase 6 run can expose. Classification per the orchestrator's rule: generic (needs only PE, x86 or Win32 semantics) goes to pe-recomp; game-specific goes to thotd-recomp.

| # | Divergence | Old (pcrecomp Python lift) | New (pe-recomp) | Class |
|---|---|---|---|---|
| D1 | x87 | fully lifted (113,507 x87 instructions in the Phase 2 histogram, `STATE.md:99`) | trapped (x87 stubs) | generic (the trap policy is generic; the stub list is the user's decision) |
| D2 | function set | 10,839 dispatch entries | ~4,365 analyzed functions | generic (analysis) plus game seeds (config) |
| D3 | indirect target miss | logs `ICALL: unresolved ...`, continues with `eax = 0` (`recomp_types.h:1490-1493`) | `pe_recomp_unresolved` then `unreachable` (`profile_recomp32.zig:219-222`) | generic (policy) |
| D4 | resolve order | full chain: import, manual, dispatch, import fallback | dispatch only | generic |
| D5 | entry flag kinds | lazy kinds 1-8 | kinds 0 and 8 | generic (contract) plus game (thotd main sets 8) |
| D6 | DF across the host boundary | pcrecomp's flags/DF model | DF function-local, cleared at entry, assumed clear across calls (`04-09-SUMMARY.md` open item 3) | generic (undecided; Phase 6 decides) |
| D7 | setjmp/longjmp | landing pads (`RECOMP_EH_FRAME` via `eh_resume`) and a shim for `__longjmp` (`run_lift.py:65-93`) | no landing pads; `__setjmp` refused (fs:) | game-specific (the mechanism must be generic Phase 9 work, but the override VAs and the scheduler are game-specific) |
| D8 | longjmp override | `sub_<longjmp>` body replaced with `thotd_watcom_longjmp()` (`run_lift.py:65-93`) | no override mechanism | generic mechanism (G8), game content (thotd) |
| D9 | call trace | `RECOMP_ENTER` calls `recomp_trace_enter` in `RECOMP_TRACE` builds | no hook | generic (G9) |
| D10 | renderer writer redirect | compile-time `-D` renames (`build.zig:126`) | none yet | generic mechanism (G7), game list (thotd `build.zig:17`) |
| D11 | alias entry | `g_alias_entry` prologue (`generate.py:473`, lifter-internal) | not emitted | none (no host reference; confirmed by grep) |
| D12 | `cs:` operand | generated as flat | refused | generic (G6) |
| D13 | BCD, `enter`, port I/O, `cli`/`sti`, `retf`, `cpuid`/`rdtsc`, `int`/`hlt`/`ud2`, system/segment | lifted or emitted by pcrecomp | refused, to trap | generic (G10) |
| D14 | CD check | patched in `work/thotd_nocd.exe` by `patch_nocd.py` | same input | game-specific, unchanged |
| D15 | data in code | excluded (`run_lift.py:` `lift_catalog`) | excluded by `[skip]` ranges (same 4 ranges) | generic config, same values |
| D16 | per-function failure | the old lifter emits C per function and keeps going | a refusal fails the whole module (`lift.zig:430-442`) | generic (G2) |

## Standard Stack

### Core
| Library / tool | Version | Purpose | Why |
|---|---|---|---|
| Zig | 0.17.1 (`/usr/bin/zig`, verified by `zig version`) | builds pe-recomp; `zig cc -c` compiles `.ll` units | same toolchain as thotd today (`AGENTS.md` build notes) |
| pcrecomp recomp32 + win32hle (vendored, pinned) | as in `third_party/pcrecomp` | host runtime | rule 1 of thotd `AGENTS.md`: do not modify |
| SDL2 | 2.32.76 (`pkg-config`) | Linux host window/audio | thotd's Linux host (`build.zig:141`) |
| SDL2_ttf | 2.24.0 (`pkg-config`) | overlay font | thotd's Linux host |

### Supporting (measurement only; not added to any project)
| Tool | Version | Use |
|---|---|---|
| Capstone (thotd `.venv`) | 5.0.7 | linear-sweep refusal census (this research) |
| pefile (thotd `.venv`) | 2024.8.26 | PE reads (this research) |

**Packages:** This phase installs no external package. The Package Legitimacy Audit is therefore not applicable; the planner must not add a package without running the gate.

## Architecture Patterns

### Output layout (recommended)

```
<out>/                     (must not be the input's folder or inside it; lift.zig:67-68)
  units/unit_0000.ll ...   <= SPLIT functions each (run_lift.py SPLIT = 400, run_lift.py:91)
  recomp_funcs.h           <= one decl per function, plus game-supplied decls
  recomp_dispatch.c        <= table sorted by VA, count, recomp_entry_va
  manifest.txt             <= extends the existing manifest (lift/manifest.zig)
  refusals.txt             <= every trap with VA, reason, and the unit
```

The dispatch as C keeps the struct layout checked by the header (`recomp_types.h:103-106`), so a size mismatch fails at compile time. A `.ll`-only dispatch is possible (`{ i32, ptr }` gives the same 16-byte layout on x86-64) but then nothing checks it. Recommended: C dispatch (Open Question Q5).

### Resolve in IR (replaces `emitLookup`, `profile_recomp32.zig:182-194`)

```llvm
; Source: recomp_types.h:1334-1349 (recomp_resolve), host_lite.c:247, :362, :361
; Illustrative; names checked against the header, the IR text is for the planner to write.
@recomp_is_import = external global ptr        ; int (*)(uint32_t), RECOMP_WEAK
declare ptr @recomp_lookup_import(i32)
declare ptr @recomp_lookup_manual(i32)
declare ptr @recomp_lookup(i32)
; ... if (is_import != null && is_import(va)) fn = lookup_import(va)
;     else fn = lookup_manual(va) ?: lookup(va) ?: lookup_import(va)
```

### Writer redirection (replaces `renames`, `build.zig:86`, `:126`)

A pe-recomp option `--rename-call <from>=<to>` (or a config `[rename]` table) rewrites the callee name of every `call`, `musttail` and `declare` in a unit that does not define `<from>`. The defining unit keeps `sub_<from>`. The dispatch table is in a non-defining unit, so its entries also use `__wrap_sub_<from>`. This reproduces `build.zig:126` exactly; `capture.c:38-42` already defines the `__wrap_` side.

### Trap lowering (replaces refusal, `emit.zig:118-120`)

A refused instruction emits `call void @pe_recomp_trap(i32 <va>, i32 <code>)` (logged, with the reason string in a table) and then the policy's exit (below). Each trap is recorded in `refusals.txt`. The x87 stub is a whole-function trap: the function publishes flags (as a normal exit does) and calls the trap at entry.

## Don't Hand-Roll

| Problem | Don't build | Use instead | Why |
|---|---|---|---|
| Import resolution | a new shim table in pe-recomp | the existing win32hle shim registry (`host_lite.c:258-290`) via `recomp_is_import` and `recomp_lookup_import` | imports are already bound to `0x7F000000`-range VAs by `pe_loader.c:110-140` |
| Binary search of the dispatch | a hash table | the header's sorted binary search (`host_lite.c:247-254`) | the host already reads a sorted table; emit it sorted |
| Frame comparison | a new image comparer | the existing `tools/frame_diff.py` (in git history at `b05a782^`) | it compares `THOTD_DUMP` files and handles 2x |
| Replay | a new input recorder | the existing `THOTD_REPLAY` format (`replaycore.c`) and `tools/replays/title_to_gameplay.txt` (git `b05a782^`) | deterministic virtual clock already exists |
| x87 emulation at trap time | a runtime FPU interpreter | the trap plus the Phase 5 plan | x87 is out of this phase's scope by user decision |
| Watcom setjmp resume | a new unwinder in pe-recomp | the game-side replacement that already exists (`src/common/watcom_setjmp.c`) pending Phase 9 | game-specific per the user's constraint |

**Key insight:** The host already implements the hard runtime parts (import shims, dispatch search, flags globals, virtual clock, frame dump). Phase 6's generic work is the emitter and the resolve order. Do not reimplement the host in pe-recomp.

## Common Pitfalls

### P1: The first host call traps
**What goes wrong:** `hle_call_guest(recomp_entry_va, ...)` enters with `g_flag_k == 0`, and the entry check branches to `llvm.trap` (`flags.zig:141-145`).
**How to avoid:** Set `g_flag_k = 8` before `src/linux/main.c:151`, or accept FK_NONE in pe-recomp (Q1).
**Warning sign:** the first run exits with SIGILL at the entry with no output from the Win32 shims.

### P2: IAT calls fail as "unresolved"
**What goes wrong:** an `call [IAT]` reads a shim VA (`0x7F000000` range). `recomp_lookup` returns NULL because only the dispatch table is searched (`host_lite.c:247-254`), so the call goes to `pe_recomp_unresolved`.
**How to avoid:** emit the full resolve chain (Architecture Patterns). Test with `zig build test`'s corpus case for an import call (add one, since no case covers `recomp_is_import`).
**Warning sign:** the first `ICALL unresolved` line names a `0x7F......` VA.

### P3: `unreachable` after a logged unresolved call
**What goes wrong:** `pe_recomp_unresolved` returns, and the `unreachable` after it is undefined behaviour (`profile_recomp32.zig:219-222`). Phase 4's harness made it exit 3 (STATE.md:131-133, 04-09 item 1); the header logs and continues with `eax = 0` (`recomp_types.h:1490-1493`).
**How to avoid:** choose the policy (Q2) and make `pe_recomp_unresolved` and the IR agree. Never leave `unreachable` after a call that can return.

### P4: One refusal removes a whole module
**What goes wrong:** `emitModuleBody` propagates the first `error.Refused` (`lift.zig:430-442`, `emit.zig:118-120`). A "lift every function" run fails on the first x87 function.
**How to avoid:** isolate per function: trap-lower refused functions and keep the others (G2). The existing test refusal rows in `refuse.zig:126-180` change from "refuse" to "trap".

### P5: Writer calls that bypass capture
**What goes wrong:** a unit that defines `sub_0058830D` and calls it directly, or a dispatch table in the defining unit, does not hit `__wrap_sub_0058830D`, so `capture.c` (and native N x) misses the call.
**How to avoid:** keep the writers' defining functions in a unit that makes no writer calls, or accept that same-unit calls are not captured (the old C build had the same rule, `build.zig:144-146`).

### P6: The Watcom longjmp is not a function in analyze
**What goes wrong:** `0x00579733` is in the pcrecomp catalog (`work/exe.functions.json`) but absent from `analyze --config` (the sweep shows `0x005796F4` ends at `0x00579733`). A `jmp` to it becomes a tail to a non-start.
**How to avoid:** add `0x00579733` to `[seeds] functions`. Verify that `analyze` then lists it.

### P7: `__setjmp` refuses on fs:
**What goes wrong:** `0x005796F4` contains `fs:` (`reason_fs_gs`, `refuse.zig`). Without a trap or override, the setjmp's unit fails.
**How to avoid:** trap-lower it (G10), or override it with the host's replacement (G8). Either way, it is a Phase 9 dependency for correct resume.

### P8: `cs:` overrides
**What goes wrong:** 265 estimated functions contain `cs:` operands, and they are refused by name (`reason_cs`). Flat memory makes `cs:` a no-op (`refuse.zig` already treats `es` as flat, the comment near `:66-67`).
**How to avoid:** lower `cs:` as flat (G6), after confirming against `recomp_types.h` that `CS_BASE` is unused in the flat Linux path. This last check was not performed; see Q6.

### P9: Stale header and dispatch
**What goes wrong:** `recomp_funcs.h` and `recomp_dispatch.c` disagree (a function in the table without a declaration).
**How to avoid:** emit both from the same list in one pass; add a test that the set of declared names equals the set of table names.

### P10: Old generated C left in the build
**What goes wrong:** `src/recomp/gen/*.c` from the old lift still compiles, and its `recomp_dispatch_table` collides with the new one (duplicate symbol).
**How to avoid:** the new build must not glob `src/recomp/gen/*.c` once `.ll` units exist. Use a separate output folder (for example `src/recomp/ll`) and delete nothing in the user's tree without asking (AGENTS.md rule 3).

## Code Examples

### Dispatch table (C form, matching the existing generator)
```c
/* Source: scripts/lifter/run_lift.py:write_merged lines 171-196 (the format pe-recomp must reproduce) */
#include "recomp_types.h"
#include "recomp_funcs.h"
const recomp_dispatch_entry_t recomp_dispatch_table[] = {
    { 0x00401000u, sub_00401000 },
    /* ... sorted ascending by VA, unique ... */
};
const uint32_t recomp_dispatch_count = N;   /* N = number of entries */
const uint32_t recomp_entry_va = 0x0057ABF2u;
```

### The entry call the host makes (what must hold)
```c
/* Source: src/linux/main.c:148-151 and host_lite.c:401-411 */
/* Before the first guest call, the entry check needs g_flag_k == 8 (flags.zig:141-145). */
g_flag_k = 8;                                   /* thotd main.c, fix (a) */
uint32_t rc = hle_call_guest(recomp_entry_va, 2, args);
```

## Validation Architecture

> Nyquist validation is enabled (`.planning/config.json`: `"nyquist_validation": true`).

### Test Framework
| Property | Value |
|---|---|
| Framework | Zig built-in `test` blocks, `zig build test --summary all` (pe-recomp) |
| Config file | `build.zig` in pe-recomp; env gates `PE_RECOMP_GAME`, `PE_RECOMP_RECOMP32_DIR` (`game_test.zig`, `interop_check.c`) |
| Quick run | `zig build test --summary all` (fresh cache recommended, as in 04-09) |
| Full suite | `zig build test --summary all -Dgame=<path to thotd.exe>` (PE_RECOMP_RECOMP32_DIR set for the header check) |
| Game-run harness | Xvfb `:99` + `env -u WAYLAND_DISPLAY DISPLAY=:99 SDL_VIDEODRIVER=x11 SDL_AUDIODRIVER=dummy` (thotd `AGENTS.md`, Testing notes) |

### Phase Requirements to Test Map

| Req / criterion | Behaviour | Test type | Automated command | File exists? |
|---|---|---|---|---|
| SC1 | one command lifts every analyzed function to units, with dispatch and entry | unit (synthetic fixture) | `zig build test` (new test in `src/lift/corpus.zig` or a new `src/lift/whole.zig`) | ❌ Wave 0 |
| SC1 | the emitted `define` count equals analyze's function count minus trapped functions | env-gated game test | `PE_RECOMP_GAME=<thotd.exe> zig build test --summary all` | ❌ Wave 0 |
| SC1 | a refused form becomes a trap block with a logged reason, and the module still builds | unit | `zig build test` (refuse table rows change to trap) | ❌ (rows exist in `refuse.zig:126-180`) |
| SC1 | the output is deterministic (two runs byte-identical) | integration | run the lift twice, `cmp` the outputs | ❌ Wave 0 (BLD-02 is Phase 10, but a cheap check now prevents drift) |
| SC2 | thotd builds from `.ll` units with no host code change beyond the listed lines | build | `zig build recomp -Drelease` in a scratch copy of thotd | ❌ (scratch copy) |
| SC2 | the game reaches the title screen on Linux | game run | Xvfb `:99`; `THOTD_REPLAY=<abs path to title_to_gameplay.txt>`; `THOTD_DUMP=<abs dir>`; `build/.../thotd_recomp game/thotd.exe`; compare the first title-screen frame and a screenshot (`import -window <id>`) against the baseline build | ❌ Wave 0 (scripts not in tree; recover from git) |
| SC2 | baseline: the current build behaves as documented on this machine | game run | same harness with `build/thotd_recomp` (built Dec 12, not rebuilt; re-verify first) | ✅ binary exists (`build/thotd_recomp`) |
| SC3 | every difference recorded with a class | document check | the difference ledger (`DIFFERENCES.md` in this phase folder) has one row per difference with `generic` or `game` and a commit; generic rows have a pe-recomp test | ❌ Wave 0 |
| SC3 | thotd diff touches only allowed files | diff check | `git -C thotd diff --stat` shows only `build.zig`, `src/linux/main.c`, `src/launcher/pipeline.c`, `scripts/lifter/*` (retired), and new files | ❌ Wave 0 |
| SC4 | an indirect miss logs its target VA | unit + game run | unit: the existing unresolved-target corpus case (`04-05-SUMMARY.md`) extended to check the log line; game: `grep "unresolved VA 0x"` on stderr, each VA cross-checked against analyze's unresolved list | partial (corpus case exists) |
| SC4 | runtime misses correspond to known sites or missing functions | analysis | compare the set of runtime-missed VAs with analyze's `unresolved` and `indirect_pending` lists | ❌ Wave 0 |

### Frame and calltrace comparison (what the baseline gives)

- **Frames:** `THOTD_DUMP=<dir>` and `THOTD_DUMP_EVERY=N` (`src/common/framedump.c:16-18`). Compare old and new folders with `tools/frame_diff.py` (recovered from git: `git -C thotd-recomp show b05a782^:tools/frame_diff.py`). Expect the first differing frame to be where x87 traps first take effect.
- **Replay:** `THOTD_REPLAY=<absolute path>` (`replaycore.c`; AGENTS.md: replay scripts must be absolute). Recover `tools/replays/title_to_gameplay.txt` from `b05a782^`. The script is deterministic by design ("menu start, then clicks every 20 frames", the file's first line).
- **Calltrace:** `--calltrace FILE` requires a trace build (`-Dtrace=true` in `build.zig:67`, `RECOMP_TRACE`). pe-recomp output has no `recomp_trace_enter` calls, so `--calltrace` produces nothing until G9 lands. With G9, old and new function-entry sequences can be diffed frame by frame.

### Sampling rate
- **Per change in pe-recomp:** `zig build test --summary all` (fresh cache) for the touched modules.
- **Per thotd change:** `zig build recomp -Drelease` in the scratch copy.
- **Phase gate:** full suite green with and without the game file (as 04-09 closed), plus the title-screen run with a logged result.

### Wave 0 Gaps
- [ ] Whole-program emitter test (SC1) in pe-recomp: none exists.
- [ ] Env-gated thotd whole-program test (count, determinism, trap rows).
- [ ] Trap-lowering tests replacing the refusal rows in `refuse.zig:126-180`.
- [ ] Import-call corpus case (resolve chain): none covers `recomp_is_import` (P2).
- [ ] Unresolved-policy test (Q2) in the corpus.
- [ ] Recovered replay script and `frame_diff.py` in a scratch folder (not the repo tree) for SC2.
- [ ] A difference ledger file for SC3.

## Security Domain

> `security_enforcement` is enabled (absent = enabled), ASVS level 1, block on high.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---|---|---|
| V2 Authentication | no | n/a (local tool) |
| V3 Session Management | no | n/a |
| V4 Access Control | no | n/a |
| V5 Input Validation | yes | the game executable is untrusted input: existing gates `pe32.identify`, `protect.check` (packed/W+X refusal, `lift.zig:90`), and the output-folder check (`lift.zig:67-68`, T-04-02) must stay in the whole-program path |
| V6 Cryptography | no | n/a (hard-coded values are not secrets) |
| V8 Data Protection | partial | generated output and logs contain no game bytes beyond VAs and reason strings; keep the game out of the repo (`.gitignore`: `src/recomp/gen/`, `game/`) |

### Known Threat Patterns for this stack

| Pattern | STRIDE | Standard mitigation |
|---|---|---|
| Malformed PE drives the lifter out of bounds | Tampering / DoS | existing `pe32` parsing gates and `error.*` returns; the whole-program path must not index past `codeRange` (`lift.zig:430-433`) |
| Dispatch table out of order: wrong function for an address | Tampering | sorted emission plus a test that the table is sorted and unique (P9) |
| Log flood from a hot unresolved site | DoS (local) | count per VA and print the first occurrence (decision for Q2) |
| Game bytes committed to the repo | Information disclosure (legal) | outputs under gitignored folders; check `git status` before any commit |

## Assumptions Log

| # | Claim | Section | Risk if wrong |
|---|-------|---------|---------------|
| A1 | `g_flag_k` is never written by the win32hle host or thotd's host after boot, beyond what the header does | Entry Kinds | a non-zero write would change the first-entry trap story; re-check by grep before fixing (grep this session found none) |
| A2 | The title screen is reached through the polygon writers, so an x87 trap there blocks it | Summary, Function Set | if the title is 2D only, the x87 risk is lower; the run decides |
| A3 | `cs:` is flat (base 0) in the Linux host, so lowering it as flat is correct | Pitfall P8 | a non-zero CS base would make the lowering wrong; `CS_BASE` is defined in the header but its value in the Linux host was not checked (Q6) |
| A4 | The linear-sweep counts approximate the CFG census within a factor of about two | Function Set | the trap count may be off; the lift run gives the real census |
| A5 | `zig cc -c` on the emitted `.ll` needs no triple, because pe-recomp emits none | build wiring | a warning only; the Phase 4 sweep used `-Wno-override-module` |
| A6 | `0x00579733` (the Watcom longjmp) is needed as a seed, not discovered by analyze | Pitfall P6 | adding the seed is cheap; if analyze finds it, the seed is redundant |
| A7 | The old build's 6,474 extra dispatch entries are mostly labels and junk, as STATE.md:106 says | Function Set | functions reached only through data pointers would be missing; criterion 4 logs them |
| A8 | win32hle's `hle_call_guest` is the only path that enters guest code from the host | Entry Kinds | grep found `hle_call_guest` at every host-to-guest site; a direct `f()` call elsewhere would have the same kind-0 issue |

**If this table were empty:** the claims would all be verified. It is not empty: A1-A8 need confirmation by the planner or by the run.

## Open Questions

1. **Entry kind at the first host call (fix (a) vs (b)).**
   - What we know: the host never writes `g_flag_k`; the first call sees 0; later calls see 8 (verified by reading `host_lite.c:401-411` and `flags.zig:141-145`).
   - What's unclear: whether the project wants pe-recomp to define the host's flag state (option b), or the host to set it (option a).
   - Recommendation: option (a) in thotd `src/linux/main.c:151`; record the host contract in pe-recomp's `profile_recomp32.zig` header comment.

2. **Unresolved-target policy (criterion 4 and Phase 4's exit 3).**
   - What we know: the header logs and continues with `eax = 0` (`recomp_types.h:1490-1493`); pe-recomp emits `unreachable` after the host call (`profile_recomp32.zig:219-222`).
   - What's unclear: whether the title screen tolerates continuing after misses (likely needed, since the old build continues).
   - Recommendation: `pe_recomp_unresolved` logs the target and the caller (`g_cur_func`), counts per VA, and returns; the IR continues with `eax = 0` as the header does. Keep an env option to exit on the first miss for debugging.

3. **Watcom setjmp/longjmp (game-specific, Phase 9 dependency).**
   - What we know: `__setjmp` at `0x005796F4` refuses on `fs:`; `__longjmp` at `0x00579733` is not an analyze start; thotd's current resume uses `RECOMP_EH_FRAME` landing pads that pe-recomp does not emit (`src/common/watcom_setjmp.c:1-30`).
   - What's unclear: whether the scheduler's `sub_0043E304` (the one the comment names) is on the title-screen path.
   - Recommendation: for Phase 6, add the longjmp seed, trap-lower `__setjmp` (or override it), and let the title-screen run show whether the scheduler's throw path is reached. If it is, this becomes a Phase 6 blocker, and the planner should decide whether to pull the landing-pad mechanism forward from Phase 9.

4. **x87 trap policy and the writers.**
   - What we know: 1,334 estimated x87 functions; the five writers contain x87 (sweep and disassembly).
   - What's unclear: whether the title screen draws through the writers. This is the first thing the run will show.
   - Recommendation: stub everything x87 as the user asked; when the first title-screen run stops, record the first trapped VA and its caller, and decide per function whether to pull in Phase 5 work.

5. **Dispatch form: C or `.ll`.**
   - What we know: the existing generator emits C with the header types; `trace.c` needs `recomp_funcs.h` anyway.
   - Recommendation: emit C for the dispatch and funcs header (checked by the compiler against `recomp_types.h`), `.ll` for code.

6. **Flat `cs:` in the Linux host.**
   - What we know: `CS_BASE` is `g_cs_base` (`recomp_types.h:258`), and `g_cs_base` is defined by `host_lite.c` (not read this session; grep only).
   - Recommendation: read `host_lite.c` for `g_cs_base` before G6 is implemented.

7. **Writer rename mechanism.**
   - Options: (a) pe-recomp `--rename-call` (generic, mirrors `build.zig:126`); (b) a host-side function-pointer table for the five writers (game-side, changes the writer call shape). Recommendation: (a).

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|---|---|---|---|---|
| Zig | pe-recomp build, `zig cc` for `.ll`, thotd build | ✓ | 0.17.1 (`/usr/bin/zig`) | — |
| pe-recomp binary | measurements, lift runs | ✓ | `zig-out/bin/pe-recomp` (Dec 17 21:08) | rebuild with `zig build` (writes `.zig-cache`, `zig-out`; both gitignored) |
| thotd image `work/thotd_nocd.exe` | all measurements | ✓ | ImageBase `0x00400000`, entry `0x0057ABF2` | — |
| thotd `.venv` (pefile, capstone) | seeds, census | ✓ | pefile 2024.8.26, capstone 5.0.7 | — |
| Python 3 | analysis scripts | ✓ | `/usr/bin/python3` | — |
| SDL2 | thotd Linux host | ✓ | 2.32.76 | — |
| SDL2_ttf | thotd Linux host | ✓ | 2.24.0 | — |
| Xvfb | game run (AGENTS.md: never start a game without it) | ✓ | `/usr/bin/Xvfb` | — |
| xdotool, ImageMagick `import` | screenshots and input | ✓ | `/usr/bin/xdotool`, `/usr/bin/import` | — |
| Built baseline `thotd_recomp` | comparison | ✓ | `build/thotd_recomp` (Dec 12) | rebuild from the current `src/recomp/gen` (scratch) |

**Missing dependencies with no fallback:** none found.
**Missing dependencies with fallback:** none.

## Sources

### Primary (HIGH confidence, read this session)
- `third_party/pcrecomp/runtime/recomp32/recomp_types.h` lines 1-125, 488-512, 1310-1352, 1466-1500, 1520-1560, 1596-1617 (read)
- `third_party/pcrecomp/runtime/win32hle/host_lite.c` lines 20-60, 235-275, 355-420 (read); symbol lines from grep (`:29`, `:53`, `:54`, `:247`, `:256`, `:260`, `:361`, `:362`, `:388`, `:401`)
- `third_party/pcrecomp/runtime/win32hle/host.c` lines 40-74 (read)
- `third_party/pcrecomp/runtime/win32hle/guest_mem.c` (grep: `:169-179`, `:181-186`)
- `third_party/pcrecomp/runtime/win32hle/pe_loader.c` (grep: `:76-100`, `:110-140`)
- `src/lift/profile_recomp32.zig` lines 1-327 (read)
- `src/lift/flags.zig` lines 116-185 (read); line 38 (grep)
- `src/lift/refuse.zig` lines 1-64 (read); test rows 126-180 (grep)
- `src/lift/cfg.zig` lines 218-235 (read)
- `src/lift.zig` lines 1-420 (read in part; line numbers via grep)
- `src/config/config.zig` lines 100-130 (read); lines 105-137 (grep)
- `src/lift/emit.zig` lines 17-37, 118-120 (grep)
- `scripts/lifter/run_lift.py` lines 1-288 (read)
- `scripts/lifter/seeds.py` (header read; count from Python import: 2,481)
- `build.zig` lines 1-200 (read); 201-end not needed
- `src/linux/main.c` lines 34, 137-151 (grep and read in part)
- `src/common/watcom_setjmp.c` lines 1-60 (read)
- `src/launcher/pipeline.c` lines 506-630 (grep)
- `CMakeLists.txt` lines 128-272 (read)
- `AGENTS.md` (thotd) lines 1-356 (read)
- `.planning/STATE.md` lines 90-152 (read); `04-09-SUMMARY.md` (read); `04-05-SUMMARY.md` sweep section (read); `04-08-SUMMARY.md` (grep)
- `/usr/lib/zig/std/Build.zig`, `Build/Module.zig`, `Build/Step/Run.zig` (grep for signatures)
- Measurements (scratchpad, this session): `analyze` without and with config; `classify.py` (Capstone 5.0.7 linear sweep); `disasm 0x0058830D`; `exe_tools.find_watcom_setjmp`; `exe_tools.find_data_in_code`; `pefile` entry and ImageBase.

### Secondary (MEDIUM)
- `docs/research/native-2x-review.md` (grep): writers and bit-exactness context
- `docs/roadmap.md` (grep): lifter port plan (out of scope)

### Tertiary (LOW)
- The sweep counts (x87 1,334 etc.) are estimates; see §Function Set and Refusal Census.

## Metadata

**Confidence breakdown:**
- Host contract (symbols, ABI, dispatch, memory): HIGH (read from source).
- Build wiring: HIGH for the points; MEDIUM for the illustrative Zig snippet (API names verified, not compiled).
- Function set and refusal census: MEDIUM (estimate; method stated).
- Title-screen outcome: LOW (not attempted; this is the phase's test).

**Research date:** 2026-12-17
**Valid until:** until pcrecomp, pe-recomp `src/lift/*`, or thotd `build.zig` change. Re-run the census and the host grep after any of those change.

## Project Constraints

### From pe-recomp `AGENTS.md` (the GSD workflow block)
- Before using Edit or Write on repo files, start through a GSD command (`/gsd-fast`, `/gsd-quick`, `/gsd-debug`, `/gsd-execute-phase`). This research wrote only `06-RESEARCH.md`, as the orchestrator asked.
- Language: Zig for the tool, C for host runtimes (PROJECT.md). Nothing copyrighted is committed (PROJECT.md constraint).
- Toolchain: not pinned; the build reports the zig version it used.

### From thotd-recomp `AGENTS.md` (hard rules, lines 47-66)
1. Do not modify `third_party/pcrecomp` or `third_party/CUI`. Work around it in our code; propose changes and wait for approval.
2. Never commit or publish game files, generated C (`src/recomp/gen/`), `work/`, `game/`, `build/`, or disc images. Check `git status` before any commit.
3. Do not run the full Recompile (lift and build) on the user's tree without asking.
4. Outward-facing or hard-to-reverse actions need approval (pushing, releases, installing packages, changing audio or input).
5. Report outcomes faithfully: say what was run, what was only compiled, and what was never run.

### Testing notes that bind this phase (thotd `AGENTS.md` lines 305-327)
- Start the game only under Xvfb with the `env -u WAYLAND_DISPLAY DISPLAY=:99 SDL_VIDEODRIVER=x11 SDL_AUDIODRIVER=dummy` line.
- Replay script paths and output paths must be absolute.
- Settings-file tests: use `XDG_CONFIG_HOME` pointing at a temporary folder.
- Never test on the user's own input devices or screen while they are working.

## Ready for Planning

Planning can begin. Blocking items for the planner, in order:
1. Decide Q1 (entry flag) and Q2 (unresolved policy). Both have recommendations.
2. Confirm the whole-program emitter shape (per-function trap lowering, units, dispatch as C).
3. Schedule the title-screen run as an early plan step. Its result decides Q3 and Q4.
