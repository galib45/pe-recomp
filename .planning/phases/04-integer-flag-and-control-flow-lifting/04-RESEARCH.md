# Phase 4: Integer, flag and control-flow lifting - Research

**Researched:** 2026-12-17
**Domain:** x86-32 → textual LLVM IR lifting (integer, flags, control flow), build-time PE rebasing, pcrecomp recomp32 host-interface compatibility
**Confidence:** HIGH for the IR shape, toolchain behaviour and interop contract (all probed locally); MEDIUM for instruction-coverage priorities and the plan split

<user_constraints>
## User Constraints (no CONTEXT.md: the user chose to plan without discuss-phase; constraints below are copied from ROADMAP.md and STATE.md, which hold the recorded decisions)

### Locked Decisions
From ROADMAP.md Phase 4 (verbatim):
- **Goal**: A user can lift a real leaf function to textual LLVM IR and run it natively, with the image rebased at build time so every absolute address in the lifted code is valid for the chosen base.
- **Requirements**: LIFT-01, RT-01
- **Success Criteria**:
  1. `lift --function <addr>` writes a `.ll` file covering integer, flag and control-flow instructions, with no `target triple` line
  2. The lifted `.ll` compiles with `zig cc -c -O2` and the resulting program prints the same result for a chosen leaf function as the original's known output
  3. The build rebases the image by applying each `.reloc` HIGHLOW fixup to the bytes and records the linked ImageBase in the manifest; the same leaf function gives the same output when lifted and run at the chosen base and at a second base (shifted-base test), so a missed fixup shows up as a diff
  4. A grep test over the lifted output finds no `nsw` or `nuw` flags on guest arithmetic, and the test passes in the repo's test run
  5. The IR is emitted through an output ABI profile. The first profile is pcrecomp's recomp32 host interface (`void sub_XXXXXXXX(void)`, global registers `g_eax`..`g_ebp`, guest addresses as `va + g_mem_base`), used at the image's own base, so lifted functions link into an existing pcrecomp-style host such as thotd-recomp's
- Spike (first plan task): `zig cc -c -O2` on real lifter output (not only a trivial `.ll`), with the final flags.
- Decisions recorded in this phase: guest memory placement (RT-01: build-time rebase from the `.reloc` table; fixed image-base mapping is opt-in and is what the recomp32 profile uses for thotd-recomp); `zig cc` as the only codegen compiler; eager vs lazy flags, decided by measuring the first hot loop.

From ROADMAP.md Open Decisions table (verbatim rows):
- Guest memory placement | Phase 4 (build-time rebase from `.reloc`, default image base 0x10000000; fixed 0x00400000 mapping opt-in)
- Codegen tooling | Phase 4 (`zig cc` only)
- Zig `.ll` spike | Phase 4, first plan task
- Lazy vs eager flags | Phase 4 (measured on first hot loop)
- Output ABI profile | Phase 4 (first profile: pcrecomp recomp32, so thotd-recomp can consume pe-recomp in Phase 6)

From REQUIREMENTS.md (verbatim):
- **LIFT-01**: Toolkit lifts integer, flag and control-flow instructions to textual LLVM IR (`.ll`)
- **RT-01**: The lifter rebases each game image at build time: every `.reloc` HIGHLOW (and, for 64-bit later, DIR64) fixup is applied to the image bytes, and the lifted code is emitted for the chosen base (default image base 0x10000000, configurable per game; the whole guest range must be reservable at startup, otherwise the tool stops and names the range). The linked ImageBase is recorded in the build manifest. Fixed mapping at 0x00400000 stays an opt-in mode

From STATE.md decisions that bind this phase:
- "Phase 4 fixes guest memory placement as build-time rebase (fixups applied to the image bytes, per pcrecomp `tools/pe/rebase.py`), with fixed 0x00400000 mapping as opt-in, default image base 0x10000000 (Linux-probed; Windows and Android unverified), and `zig cc` as the only codegen compiler."
- "[Phase 03 P06]: Calling-convention evidence: per-function register write counts at direct call sites (eax, ecx, edx, ebx, esi, edi, ebp) with cc=unknown; verdict deferred to Phase 4."
- "Rule for changes found in integration: needs only PE/x86/Win32 semantics → pe-recomp; a choice for one game → the game project."
- Phase 1 D-08: "Generated output goes to `src/recomp/gen/`. It is gitignored and never committed." [VERIFIED: .planning/phases/01-toolkit-skeleton-and-game-input/01-CONTEXT.md:32]

### the agent's Discretion
Everything not fixed above: module layout, IR text conventions, CFG construction, instruction set for this phase, manifest format, CLI option names, test harness design, how the shifted-base test is wired into the repo's test run.

### Deferred Ideas (OUT OF SCOPE)
- x87 (Phase 5), whole-program lift, dispatch table generation and alias entries (Phase 6), Unicorn per-function oracle (Phase 7), Win32 import shims (Phase 8), pluggable calling conventions, SEH and `fs:`-based TEB (Phase 9), splitting into units and parallel build (Phase 10), `pert` (Phase 11).
- Copying code from pcrecomp (REQUIREMENTS Out of Scope: "Copying code from pcrecomp, recomp-kit, xboxrecomp, n64recomp or rexglue | Reference material only"). The interop contract is reproduced from reading, not copied.
</user_constraints>

## Summary

Phase 4 turns Phase 3's function list into textual LLVM IR for one function at a time (`lift --function <addr>`), through an output ABI profile whose first and only implementation is pcrecomp's recomp32 host interface. I probed the whole path in a scratch directory: a hand-written `.ll` in the proposed shape (external `i32` register globals, guest memory as `getelementptr i8, ptr inttoptr(g_mem_base), i64 zext(va)`, per-flag `i1` locals, `llvm.{u,s}{add,sub}.with.overflow`, `llvm.ctpop.i8` for PF, `switch` dispatch, `musttail`) compiles with `zig cc -c -O2` for x86_64-linux, aarch64-linux, aarch64-linux-android and x86_64-windows-gnu. Linked with a small C harness, the lifted thotd function 0x0047694C matched the **original bytes executed natively on the CPU in a 32-bit process** on 2000 random and edge-case inputs, byte for byte. The object file is byte-identical across two compiles.

Three findings shape the plan. (1) **Native i386 oracle is available now.** This kernel runs `x86-linux-musl` binaries built by `zig cc`, so the "original's known output" for SC2/SC3 comes from running the original function bytes on the real CPU. It runs under seccomp strict mode, which allows only raw `write`/`exit`, so untrusted game code cannot do anything else. Unicorn is not installed and is not needed until Phase 7. (2) **Flags: emit them eagerly as `i1` SSA locals.** LLVM's mem2reg plus DCE deletes every flag nobody reads. In the probe, only the flags published at `ret` survived `-O2`. That makes C-style lazy flags (pcrecomp's `FK_*` triple) pointless inside a function. They are needed only at the boundary, where recomp32 expects `g_flag_k/a/b/cf`. Publish `FK_EFLAGS` (8) plus a packed EFLAGS word there. (3) **Phase 3 has no per-function CFG.** Its walker keeps a global `covered` map, so a jump into an already-decoded block is not recorded as a block start (`walkBlock` returns at once on covered bytes). The lifter needs its own per-function recursive descent that uses Phase 3's function-start set, table list and tail-call rule as inputs.

The recomp32 contract that the IR must reproduce, read from `recomp_types.h` and the generated thotd C:
- On entry: `g_cur_func = own VA`, registers loaded from `g_eax..g_edi`, flags loaded from `g_flag_*`, DF clear.
- Before a direct call: push `RECOMP_RETADDR` (`0xDEAD0000`) at `esp-4`, store all registers and flags out, call `void sub_XXXXXXXX(void)`, reload everything, then restore `g_cur_func`.
- `ret`: `esp += 4 (+imm16)`, flags out, registers out, `ret void`.
- Indirect targets go through `recomp_lookup*`.
- Loops call `recomp_yield_hook` every `0x10000` back edges (thotd's win32hle installs that hook).
- Addresses are `va + g_mem_base`. On Linux, thotd reserves the guest's 4 GB anywhere (`mmap(NULL, 4GB, PROT_NONE, MAP_NORESERVE)`) and maps the exe at its own ImageBase 0x00400000 inside it. The recomp32 profile is therefore used with base = linked base (no rebase); the shifted-base test exercises the rebase.

**Primary recommendation:** Build `src/lift/` as: rebase (bytes + manifest) → analysis on the rebased image → per-function CFG → instruction semantics into a deterministic IR text builder (named temporaries, allocas in the entry block, align 1, no poison flags) → recomp32 profile hooks for entry, exit, call, tail and indirect. Prove each instruction form against the native i386 oracle on synthetic snippets. Prove SC2/SC3 on thotd 0x00426E68 (reads relocated data tables) and 0x0047694C (flag-heavy: `sbb` consuming CF from `shl`).


<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| LIFT-01 | Lift integer, flag and control-flow instructions to textual `.ll` | IR model (Pattern 2), flag model (Pattern 3), instruction set (Instruction Coverage), CFG (Pattern 1), recomp32 profile (Pattern 4), probes P1–P5 |
| RT-01 | Build-time rebase from `.reloc` HIGHLOW; emit for chosen base; record linked ImageBase in manifest; default 0x10000000; fixed mapping opt-in | Rebase design (Pattern 5), manifest (Pattern 6), shifted-base test (Validation Architecture), pitfalls 7–9 |
</phase_requirements>

## Project Constraints (from AGENTS.md)

- Language: Zig for the tool, C for host runtimes (the test harness and oracle are C) [VERIFIED: AGENTS.md "Constraints"]
- Input is user-supplied; nothing copyrighted is committed. Lifted `.ll`, rebased images, oracle outputs and expected values derived from game bytes must stay in gitignored output (`src/recomp/gen/`) or be produced at test time, never committed.
- 32-bit x86 only; do not hard-code 32-bit assumptions where avoidable (ARCH-01 later): keep pointer width in the profile, not scattered.
- Toolchain not pinned; the build reports the zig version. Codegen is `zig cc` only (Zig 0.17.1 bundles Clang/LLVM 22.1.8). Do not use system clang 23.1.5 in the pipeline.
- Emit no `target triple` line; let `zig cc -target` set it (STACK.md).
- Not to use: mcsema, linking the LLVM C API, Capstone in product code, a Python lifter.
- No copying from pcrecomp/recomp-kit/xboxrecomp/n64recomp/rexglue: they are reference material only.
- GSD workflow: edits go through GSD commands (the executor's concern).
- Tests: `zig build test`; game-gated tests use `-Dgame=<path>` (README: exporting `PE_RECOMP_GAME` alone leaves cached runs).

## Architectural Responsibility Map

This is a build-time tool plus a C test host, so the tiers are pipeline stages, not web tiers.

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Apply HIGHLOW fixups, patch ImageBase, write manifest | PE stage (`src/pe/rebase.zig`) | CLI (`lift`) | Pure byte transform of the image; reuses `relocs.walkBlocks` bounds checks |
| Function starts, tables, tail-call targets | Analysis (`src/analyze/discover.zig`, existing) | — | Phase 3 output, consumed read-only (Anti-Pattern 3: lifter never mutates analysis) |
| Per-function CFG (leaders, blocks, edges) | Lift stage (`src/lift/cfg.zig`, new) | Analysis (inputs) | Phase 3 has no per-function block list; the lifter builds its own |
| x86 semantics → IR (integer, flags, control) | Lift stage (`src/lift/x86.zig`, `flags.zig`) | Decoder (`src/x86/`) | Needs decoder fields not exported yet (prefixes, segment, flag masks) |
| Host interface: globals, call/ret/tail/indirect, flag publication, back-edge yield | Profile (`src/lift/profile_recomp32.zig`) | — | SC5: the interface is a profile, swappable later |
| `.ll` text, naming, determinism | Emit (`src/lift/ir.zig`) | — | One writer, fixed formatting |
| Codegen | `zig cc -c -O2` (external process / build.zig `addCSourceFile`) | — | Locked decision |
| Running lifted code in tests | C test host (`test/lift/harness.c`) | build.zig steps | Defines recomp32 globals, reserves guest 4 GB, loads image |
| Reference output | Native i386 oracle (`test/lift/oracle32.c`, `x86-linux-musl`) | — | Executes original bytes on the real CPU |

## Standard Stack

No new external packages. Everything below is already in the repo or in the Zig toolchain.

### Core
| Component | Version | Purpose | Why |
|-----------|---------|---------|-----|
| Zig | 0.17.1 (local `zig version`) | Tool, build, `zig cc` | Locked [VERIFIED: local `zig version` → 0.17.1] |
| LLVM/Clang inside Zig | 22.1.8 | `.ll` → object | Accepts textual IR via `zig cc -c`, `zig build-exe foo.ll`, and `build.zig` `addCSourceFile(.ll)` [VERIFIED: probes P1, P4] |
| Zydis (vendored) | 4.1.1 + Zycore 1.5.2 | Decoding | Existing (`src/x86/zydis_shim.c`); needs more exported fields (below) |
| LLVM intrinsics | LLVM 22 | `llvm.{u,s}{add,sub}.with.overflow.i32`, `llvm.ctpop.i8`, `llvm.fshl/fshr.i32` (rotates), `llvm.trap` | Exact flag semantics without hand bit-twiddling; compile on all targets [VERIFIED: probe P1 for with.overflow/ctpop/trap] |

### Supporting (tests only)
| Component | Purpose | When |
|-----------|---------|------|
| `zig cc -target x86-linux-musl` | Builds the native i386 oracle that runs original bytes | SC2/SC3 references, per-instruction corpus [VERIFIED: probe P2, kernel runs i386 ELF] |
| Capstone 5.0.9 (vendored, test-only) | Already the decoder oracle | Unchanged |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Native i386 oracle | Python `unicorn` | Not installed (`ModuleNotFoundError`); adds a package; Unicorn is Phase 7's job. Native CPU is the strongest reference available today |
| Per-flag `i1` SSA (eager) | pcrecomp-style lazy triple in IR | Lazy exists to spare a C compiler work; in IR, DCE already removes unread flags (probe P3). Lazy adds runtime `kind` dispatch at joins |
| `getelementptr i8` off `inttoptr(g_mem_base)` | `inttoptr(add(base, va))` per access | Same semantics; GEP form keeps one `inttoptr` per function and is friendlier to LLVM |
| Registers as function locals (load at entry, store at exits/calls) | Every access to `@g_eax` directly | Locals let LLVM keep registers in host registers; globals would be reloaded after each guest store that may alias them (pcrecomp `RECOMP_LOCAL_REGS` rationale) |

**Installation:** none.

## Package Legitimacy Audit

No external packages are installed in this phase (no npm/PyPI/crates). Unicorn was considered and rejected (see Alternatives). Capstone and Zydis are already vendored with verified hashes (Phase 2).

| Package | Registry | Verdict | Disposition |
|---------|----------|---------|-------------|
| (none) | — | — | — |

**Packages removed due to [SLOP] verdict:** none
**Packages flagged as suspicious [SUS]:** none

## Architecture Patterns

### System Architecture Diagram

```
 user game exe (read-only)          --base / [image] base (default 0x10000000;
        │                            recomp32 thotd use: linked base 0x00400000)
        ▼
 ┌────────────────────┐   delta = base - linked
 │ Rebase (pe)        │── apply every HIGHLOW: word += delta; patch OptionalHeader.ImageBase
 │ refuse: other reloc│── refuse: site not file-backed, straddles section/file end,
 │ types, bad base    │   base not 64 KB aligned, image end > 4 GB
 └───────┬────────────┘
         │ rebased bytes (in memory) ──────────────► <out>/image.exe (rebased PE)
         ▼                                           <out>/manifest.txt (linked_image_base, ...)
 ┌────────────────────┐
 │ Analysis (Phase 3) │  function starts, tables (+entries), sites, tail-call rule
 └───────┬────────────┘
         │ start VA (= --function, mapped to rebased VA)
         ▼
 ┌────────────────────┐   leaders: start, jcc targets+fallthrough, jmp targets,
 │ Per-function CFG   │   table entries; jmp/fallthrough to another function start
 │ (recursive descent)│   = tail call; target outside code = refuse
 └───────┬────────────┘
         │ blocks in ascending VA order
         ▼
 ┌────────────────────┐   unsupported form ──► exit 1: "lift: 0xVA: unsupported <mnemonic>"
 │ Instruction        │   (nothing written, no partial .ll)
 │ semantics → IR     │
 └───────┬────────────┘
         │ calls profile hooks: entry / exit(ret) / call / tail / indirect / backedge
         ▼
 ┌────────────────────┐
 │ recomp32 profile   │  externs g_eax..g_edi, g_mem_base, g_flag_*, g_cur_func,
 └───────┬────────────┘  recomp_lookup*, recomp_yield_hook, g_backedges
         ▼
 <out>/sub_XXXXXXXX.ll  ──zig cc -c -O2 -Wno-override-module──► .o
         │                                                       │
         │   test/lift/harness.c (defines globals, 4 GB reserve,  │
         │   loads image.exe sections at base, sets regs) ◄──────┘
         ▼
   stdout: inputs -> eax.. flags     ══ diff ══   test/lift/oracle32.c (i386, seccomp strict):
                                                   original bytes at their VA, same inputs
```

### Recommended Project Structure
```
src/
├── pe/rebase.zig          # NEW: rebase(bytes, base) -> rebased copy + counts; reuses relocs walk
├── lift.zig               # NEW: `lift` CLI handler (replaces the reserved null handler in main.zig)
├── lift/
│   ├── cfg.zig            # NEW: per-function recursive descent -> blocks, edges, kinds
│   ├── ir.zig             # NEW: deterministic .ll text builder (named temps, labels, types)
│   ├── x86.zig            # NEW: operand read/write, address calc, instruction semantics
│   ├── flags.zig          # NEW: flag computations (add/sub/logic/shift/inc/dec/neg/mul), cc predicates
│   ├── profile.zig        # NEW: Profile interface (vtable or comptime struct)
│   ├── profile_recomp32.zig # NEW: recomp32 implementation
│   └── manifest.zig       # NEW: key=value manifest writer
├── x86/zydis_shim.{c,h}   # EXTEND: attributes, operand_width, address_width, mem segment, cpu flag masks
└── x86/decode.zig         # EXTEND: Zig mirror of the new fields (size test updated)
test/lift/
├── harness.c              # NEW: recomp32 test host (C)
├── oracle32.c             # NEW: native i386 oracle (C, x86-linux-musl, seccomp strict)
└── corpus.zig             # NEW: synthetic instruction snippets (our own bytes, committable)
```

### Pattern 1: Per-function CFG built by the lifter
**What:** Recursive descent from the function start over the rebased bytes. Instructions are keyed by VA (overlapping instruction streams are allowed). Leaders are: the start; every jcc target and fall-through; every in-function `jmp` target; every entry of a resolved table (`Site.resolved`, `Site.table`, entries read from the rebased image); and the instruction after a `call` (optional, for readability). A `jmp rel` whose target is another function start is a tail call (same literal rule as Phase 3 D-03). Fall-through into another function start: lower it as a tail call too, to keep code size bounded and match the D-03 spirit. Any target outside the code section stops the lift with an error.
**Why not reuse Phase 3 blocks:** `Walker.walkBlock` stops as soon as `covered[off]` is set, so a branch into the middle of decoded code never becomes a block start, and `block_owners` is first-claim across functions [VERIFIED: src/analyze/discover.zig:547-560]. Ownership is for size reporting, not for code generation.
**Shared code:** If a function's descent reaches blocks that Phase 3 assigned to another owner, duplicate them in this function (pcrecomp's alias-entry trick is a Phase 6 size optimisation).
**Determinism:** Emit blocks in ascending VA order. Use sorted arrays, never hash-map iteration order.

### Pattern 2: Register and memory model (verified IR shape)
- Entry block: one `alloca i32` per GPR (eax ecx edx ebx esp ebp esi edi), one `alloca i1` per status flag (cf pf af zf sf of) and one for df. All allocas must sit in the entry block, or mem2reg will not promote them. Load the registers from the profile's globals; decode flags from the profile; set df = 0.
- Partial registers: `al/ah/ax` reads use `trunc`/`lshr`; writes use `and`/`or` merges into the 32-bit alloca. Never use separate allocas for sub-registers.
- Guest memory: `%mb = load i64, ptr @g_mem_base` once per function, `%mem = inttoptr i64 %mb to ptr`. Each access is `getelementptr i8, ptr %mem, i64 (zext i32 %va to i64)` followed by `load/store iN ..., align 1`. Accesses are non-volatile. Do **not** use `inbounds` on the GEP. Do not emit TBAA. Do not mark `%mem` noalias.
- Effective address: compute `base + index*scale + disp` in `i32` with wrapping `add`/`mul`/`shl` (no flags), then `zext` to i64. The 32-bit wrap is the guest's semantics.
- Exits: store all eight registers to their globals before `ret`, before any call, and before any tail call.
[VERIFIED: probe P1, harness matched the native CPU on 2000 inputs]

### Pattern 3: Flags (decision input for "eager vs lazy")
- Every flag-writing instruction stores each **defined** flag into its `i1` alloca, computed eagerly:
  - `add/sub/cmp/neg`: value and CF from `llvm.uadd/usub.with.overflow.i32` (for 8/16-bit, the iN variants); OF from `llvm.sadd/ssub.with.overflow`.
  - ZF `icmp eq r, 0`. SF `icmp slt r, 0` at the operand width. PF = even parity of the low byte (`ctpop.i8 & 1 == 0`). AF = bit 4 of `a ^ b ^ r`.
- `inc/dec` do not write CF. Logic ops clear CF and OF; AF is undefined there (write 0, as pcrecomp does). Shifts take the masked count (`& 31`, also for 8/16-bit operands). A count of 0 leaves every flag and the destination unchanged: emit a `select` on `count != 0` for each flag. CF is the last bit shifted out, which is 0 when the count is above the width (except SAR).
- `adc/sbb` read CF: `sbb` CF = `a <u b | (a == b & cf)`; `adc` CF = `r <u a | (r == a & cf)`.
- Condition codes read the allocas: jg = `!zf & (sf == of)`, ja = `!cf & !zf`, and so on. In the IR, a jcc at a join point needs no special case.
- **Measured (probe P3):** at `-O2`, every intermediate flag of 0x0047694C was deleted. The only flag code left (`popcnt` ×2) packs the flags published at the two `ret`s. Recommendation: **eager per-flag `i1`**. The cost lives only at function exits, calls and tail calls (pack + 4 global stores). The roadmap's "measure on the first hot loop" task should confirm that a lifted loop body contains no `set*`/`popcnt` for unread flags, and report the per-exit cost.
- Undefined flags (Zydis `cpu_flags->undefined`): give them a deterministic value (`imul` → ZF/SF/PF from the result, AF=0). The oracle compares only defined flags (mask each instruction's undefined set; final compare mask `0x8D5` = CF|PF|AF|ZF|SF|OF).

### Pattern 4: recomp32 profile (interop contract)
Values read in `third_party/pcrecomp/runtime/recomp32/recomp_types.h` (thotd-recomp tree):
- Globals: `extern uint32_t g_eax, g_ecx, g_edx, g_esp;` and `extern uint32_t g_ebx, g_esi, g_edi, g_ebp;` [VERIFIED: recomp_types.h:51,59]. `extern ptrdiff_t g_mem_base;` [VERIFIED: recomp_types.h:220]. `RECOMP_WEAK uint32_t g_flag_k, g_flag_a, g_flag_b, g_flag_cf;` [VERIFIED: recomp_types.h:92]. `extern uint32_t g_cur_func;` [VERIFIED: recomp_types.h:1283].
- In IR: `@g_eax = external global i32` (…for all eight registers), `@g_mem_base = external global i64` (ptrdiff_t on a 64-bit host), `@g_flag_k/@g_flag_a/@g_flag_b/@g_flag_cf/@g_cur_func = external global i32`. For a 32-bit host later, `g_mem_base` becomes i32. Keep that width in the profile.
- Address: `#define ADDR(va) ((uintptr_t)(uint32_t)(va) + g_mem_base)` [VERIFIED: recomp_types.h:233]. thotd's Linux build does not define `RECOMP_FLAT_MEMORY` (only its Windows flags add `-DRECOMP_FLAT_MEMORY`) [VERIFIED: thotd-recomp/build.zig:85-110 read via shell], so this form is the one in use.
- Function shape: `typedef void (*recomp_func_t)(void);` [VERIFIED: recomp_types.h:100]. Name `sub_%08X` with uppercase hex (`void sub_0047694C(void)` in the generated thotd C) [VERIFIED: thotd-recomp/src/recomp/gen/recomp_0005.c, recomp_funcs.h:3616].
- Entry: `#define RECOMP_ENTER(va) (g_cur_func = (va), RECOMP_FLAGS_IN())` [VERIFIED: recomp_types.h:1553].
- Flags across transfers: `#define RECOMP_FLAGS_OUT() (g_flag_k = _flag_k, g_flag_a = _flag_a, g_flag_b = _flag_b, g_flag_cf = _cf)` [VERIFIED: recomp_types.h:93]. Kinds: `FK_NONE = 0, FK_CMP, FK_ADD, FK_TEST, FK_BT, FK_FCOM, FK_INC, FK_DEC, FK_EFLAGS` → FK_EFLAGS = 8 [VERIFIED: recomp_types.h:492-511]. `#define FK_KIND(k) ((k) & 0xFFu)`, shift in bits 8+ [VERIFIED: recomp_types.h:520-522]. In FK_EFLAGS form: CF bit 0, PF bit 2, ZF bit 6, SF bit 7, OF bit 11 (`recomp_cond`), AF bit 4 (`recomp_flags_pack`), `RECOMP_EFLAGS_FIXED 0x00000202u` [VERIFIED: recomp_types.h:536-542, 651, 666-673].
  - **OUT (ret, call, tail):** `g_flag_k = 8`, `g_flag_a = pack(cf,pf,af,zf,sf,of) | 0x202`, `g_flag_b = 0`, `g_flag_cf = cf`.
  - **IN (entry, after call):** decode every kind. Implement `recomp_eflags` semantics as an internal IR function (`FK_NONE/FK_FCOM`: only CF from `g_flag_cf`, rest 0; FK_ADD/INC/CMP/DEC/TEST/BT: recompute from a, b; FK_NARROW shift in bits 8+). Hosts such as native32/vxd32 write non-EFLAGS kinds [VERIFIED: grep native32.c:1060, vxd32.c:2354], so decoding only FK_EFLAGS is not enough. Write it once as `define internal` in each `.ll`. Unused decodes disappear at `-O2` because the loads are non-volatile.
- Direct call: `RECOMP_CALL_P`: `_caller = g_cur_func; PUSH(esp, RECOMP_RETADDR); RECOMP_FLAGS_OUT(); RECOMP_REGS_OUT(); func(); RECOMP_REGS_IN(); g_cur_func = _caller;`, then the lifter emits `RECOMP_FLAGS_IN()` [VERIFIED: recomp_types.h:1413-1421; lift32.py:1636,1672]. `#define RECOMP_RETADDR 0xDEAD0000u` [VERIFIED: recomp_types.h:1356-1358]. In IR, restore `g_cur_func` with the caller's own VA constant.
- `ret` / `ret n`: `RECOMP_FLAGS_OUT(); esp += 4 (+n); return;` [VERIFIED: lift32.py:1700-1704]. The return address is never read or checked.
- Tail call (`jmp` to a function start): pcrecomp uses `RECOMP_ITAIL(va)` through the dispatch table, with `musttail` [VERIFIED: recomp_types.h:1505-1528]. For a known start, emit the IR `musttail call void @sub_X()` followed by `ret void`, after registers and flags are out. `musttail` needs identical prototypes: it failed on `void(i32)` vs `void()` [VERIFIED: probe P1 error "cannot guarantee tail call due to mismatched parameter counts"]. Every lifted function is `void()`, so this holds.
- Indirect call/jump: `recomp_resolve` is `static inline` in the header and is not a linkable symbol. The IR must replicate it with linkable pieces: `recomp_is_import` (weak function pointer), then `recomp_lookup_manual`, then `recomp_lookup`, then `recomp_lookup_import` [VERIFIED: recomp_types.h:1313-1349]. On a miss, pcrecomp's ICALL sets `eax = 0` and logs. In this phase, emit a call to an internal cold miss path that calls `llvm.trap` (loud). Phase 6 SC4 replaces it with logging. Local dispatch (`jmp [table+idx*4]`, register jumps whose targets are leaders): `switch i32 %target` over in-function leaders, default = indirect tail call (pcrecomp `_computed_jump`/`_ljump`) [VERIFIED: lift32.py:1749-1764, recomp_0005.c `_ljump` switch].
- Back-edge yield: thotd's win32hle installs `recomp_yield_hook` in a constructor [VERIFIED: host_lite.c:416-418], and the generated thotd C has `RECOMP_BACKEDGE()` before every backward branch (64 in recomp_0005.c; 27 of 28 files) [VERIFIED: grep counts]. `RECOMP_BACKEDGE` increments `g_backedges` and, every `RECOMP_YIELD_EVERY` (0x10000) back edges, calls the hook with registers out [VERIFIED: recomp_types.h:1608-1617]. The recomp32 profile must emit this, or a guest spin-wait on another thread's flag hangs in Phase 6.
- DF: a per-function local in pcrecomp (`int _df = 1;` at every entry) [VERIFIED: recomp_0005.c]. Start DF clear (forward) at entry. It is not carried across calls.
- x87, MMX and SSE globals (`g_st`, `g_fp_top`, `g_fpu_cw`) stay global in recomp32. This phase does not touch them; Phase 5 must flush any locals before calls.
- How the host calls the guest: `hle_call_guest` pushes the args right to left, then `RECOMP_RETADDR`, calls `f()` and reads `g_eax` [VERIFIED: host_lite.c:401-414]. The test harness should do exactly the same.

### Pattern 5: Rebase (RT-01)
- Work on a copy of the file bytes. For each HIGHLOW site (`relocs.highlowSites` returns site RVAs, sorted [VERIFIED: src/pe/relocs.zig:165-176]), map the RVA to a file offset with `pe32.rvaToOffset`. That returns null for sections without file bytes [VERIFIED: src/pe/pe32.zig:167-180]. Then do `word = word +% delta`.
- Patch ImageBase at optional header offset 28 (`readLayout` reads `image_base` at `opt + 28`, where `opt = e_lfanew + 24`) [VERIFIED: src/pe/pe32.zig:214-220].
- Refuse, with a message that names the reason:
  - relocation types other than ABSOLUTE(0)/HIGHLOW(3) when delta ≠ 0 (`RelocType` enum, src/pe/relocs.zig:6-16);
  - a HIGHLOW site that is not file-backed or whose 4 bytes run past the section or file end;
  - a base not aligned to 64 KB;
  - `base + SizeOfImage > 2^32`;
  - an image with no relocation directory and delta ≠ 0.
- Delta 0 (the recomp32/thotd case): no change, but still write the manifest.
- Run the Phase 3 analysis on the **rebased** image. `discover.Inputs.image_base` and the stored VAs then agree, and every VA the lifter sees (function starts, branch targets, table entries, relocated immediates such as `mov dword [eax+0x2c], 0x427cb4`) is already in the chosen base's coordinates. There is no `+delta` bookkeeping anywhere in the lifter.
- `--function` takes the **linked** VA (what `analyze` and `disasm` print). The lifter maps it with `+delta` and the manifest records both.
- Write `<out>/image.exe` (the rebased PE) when delta ≠ 0, so a host or the harness can load it at its new base. This mirrors pcrecomp `tools/pe/rebase.py` (read, not copied), which also applies HIGHLOW by hand and patches ImageBase.

### Pattern 6: Manifest
Plain `key=value` lines in fixed order, no timestamps or absolute paths (BLD-02 groundwork). For example:
`manifest_version=1`, `tool=pe-recomp`, `zig=<builtin.zig_version_string>`, `input_sha256=<hex>`, `profile=recomp32`, `original_image_base=0x00400000`, `linked_image_base=0x10000000`, `delta=0x0fc00000`, `highlow_applied=50632`, `function=0x0047694c->0x1007694c`, `output=sub_1007694C.ll`.
The thotd HIGHLOW count (50632) was measured with pefile in this session; the repo's per-section counts are 28902 BEGTEXT + 21730 DGROUP = 50632 [VERIFIED: `inspect` output reloc_section lines].

### Anti-Patterns to Avoid
- **Unnamed SSA values (`%0`, `%1`, …):** LLVM requires them to be numbered in order, blocks included, so one emitter mistake makes the IR invalid. Use named temporaries (`%t123`, a per-function counter) and labels `b_XXXXXXXX`.
- **`volatile` guest memory (as pcrecomp's `MEM32` does):** It blocks all optimisation, and the separate-global register model does not need it.
- **Hash-map iteration in output:** It is non-deterministic. Sort first.
- **Partial output on failure:** Write to a temp name and rename only after a successful lift.
- **Comments with raw decoder text:** Sanitise to printable ASCII. A newline in a `;` comment would break the IR.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Carry/overflow of add/sub | bit formulas on xor/and | `llvm.uadd/usub/sadd/ssub.with.overflow.iN` | Exact at every width, folds well (probe P3) |
| Parity | shift/xor ladder | `llvm.ctpop.i8` | One instruction (`popcnt`) or a short table on other targets |
| Rotates | shl/lshr pairs with masked counts | `llvm.fshl.i32` / `llvm.fshr.i32` | Defined for every count; no poison |
| Reference outputs | hand-derived expected values | native i386 oracle running the original bytes | The real CPU is the specification |
| Codegen | system `clang`/`llc` | `zig cc -c -O2` | Locked decision; LLVM 22 vs system 23 mismatch |
| Compiling `.ll` in the build | shelling out to `zig cc` by hand in build.zig | `module.addCSourceFile(.{ .file = <.ll LazyPath>, .flags = &.{"-O2","-Wno-override-module"} })` | Works in Zig 0.17.1 (probe P4) and caches correctly |
| Relocation walk | a new parser | `relocs.zig` `walkBlocks` / `highlowSites` | Already bounds-checked and tested |

**Key insight:** Most lifter bugs come from flag and width edge cases. Use intrinsics for the arithmetic, and use the real CPU as the oracle. That way neither the semantics nor the expected values are hand-written guesses.

## Instruction Coverage (minimum set for this phase)

I measured coverage over code reachable from the 3261 functions `analyze` finds (recursive descent with Capstone in the thotd venv, scratch script): 200,931 instructions, of which 27,892 are x87 [VERIFIED: scratch scan of thotd.exe, this session]. The linear-sweep `inspect --histogram` overcounts `add` (132,244) because zero data bytes decode as `add [eax], al`. Do not use it to rank mnemonics.

Reachable integer and control counts (top): mov 53683, add 23930, push 15346, pop 12613, call 10932, cmp 6604, xor 3981, ret 3901, je 3891, sub 3619, test 3572, jne 3362, lea 3216, jmp 3173, sar 3164, and 2304, inc 1691, shl 1666, adc 1518, or 1201, dec 1045, jbe 851, jb 743, movsx 667, jl 593, jle 485, sbb 485, sahf 472, ja 469, idiv 430, setne 422, jge 371, imul 326, movsd(string) 289, jg 267, rep movsd 226, shr 206, neg 196, jae 187, movzx 56, nop 50, sete 49, xchg 42, div 36, not 33, cwde 22, cdq 15, jns/js 14/12, loopne 15, loope 12, leave 12, rcl 12, rcr 9, clc 9, jecxz 9, repne scasb 26, stos*/lods*/movs*/cmps*/scas* small counts, rol 6, ror 2, pushal/popal 6/5, popfd 5, pushfd 1, lahf 4, cld 7, std 5, cmc 2, stc 1, mul 3, cwd 2, cbw 1.

**Required in Phase 4** (covers all real integer code above):
- Move/convert: `mov` (r/m/imm, 8/16/32-bit, incl. `ah/bh/ch/dh`), `movsx`, `movzx`, `lea`, `xchg`, `push`/`pop` (r/m/imm, 16- and 32-bit forms), `pushad`/`popad`, `leave`, `cwde`, `cdq`, `cwd`, `cbw`, `nop`, `setcc` (all 16), `xlatb` (cheap).
- Arithmetic: `add`, `adc`, `sub`, `sbb`, `cmp`, `inc`, `dec`, `neg`, `imul` (1-, 2- and 3-operand), `mul`, `div`, `idiv`.
- Logic: `and`, `or`, `xor`, `not`, `test`.
- Shifts and rotates: `shl/sal`, `shr`, `sar`, `rol`, `ror`, `rcl`, `rcr` (imm, 1 and `cl` forms); `shld`/`shrd` if present (none in thotd's histogram, optional).
- Flag ops: `clc`, `stc`, `cmc`, `cld`, `std`, `sahf`, `lahf`, `pushfd`, `popfd` (pack/unpack the `i1` flags).
- Strings: `movs*`, `stos*`, `lods*`, `scas*`, `cmps*` (b/w/d), with `rep`/`repe`/`repne`. Lower as an IR loop on `ecx` that honours DF. Do not use `memcpy`: overlapping `rep movs` must copy element by element, as pcrecomp's `recomp_rep_movs` notes.
- Control: `jcc` (all 16), `jmp rel`, `jmp [table+idx*4]` (switch), `jmp reg/mem` (switch over leaders, else indirect tail), `call rel`, `call reg/mem` (indirect via resolve), `ret`, `ret imm16`, `loop`, `loope`, `loopne`, `jecxz`.

**Refuse with a clear error in Phase 4:** x87 / `wait` (Phase 5), SSE/MMX, `int`/`int3`/`into`/`hlt`/`ud2` (trap, Phase 6), `in`/`out`/`ins`/`outs`, `cli`/`sti`, BCD (`aaa`/`aas`/`daa`/`das`/`aam`/`aad`), `bound`, `arpl`, `verr`, `sldt`/`lldt`, `les`/`lds`, segment-register moves (`mov es, ecx` seen at 0x0058D590), far `call`/`jmp`/`retf`/`iretd`, `lock` prefix (single-threaded semantics could ignore it, but refuse until decided), the 16-bit address-size prefix (0x67), `cpuid`, `rdtsc`, `enter` (29 hits, most likely in data decoded as code; refuse until a real use appears).

**Segment overrides:** `fs:` → profile hook (recomp32: `g_fs_base + addr`, `extern uint32_t g_fs_base` [VERIFIED: recomp_types.h:239]). Phase 9 owns TEB semantics, so in Phase 4 lower it only if a test needs it, otherwise refuse. `es:` with a flat selector equals plain `ds` in Win32 flat mode, but because `es` gets loaded in thotd's 0x0058D5xx routines, refuse `es:` when the function also writes `es`.

### Decoder fields to export (shim extension)
The current `pe_insn` (848 bytes, `static_assert(sizeof(struct pe_insn) == 848 …)` [VERIFIED: src/x86/zydis_shim.c:14]; Zig `test "@sizeOf(Insn) == 848"` [VERIFIED: src/x86/decode.zig:38-41]) lacks:
| Field | Zydis source | Why |
|-------|--------------|-----|
| `attributes: u64` | `ZydisDecodedInstruction.attributes` [VERIFIED: DecoderTypes.h:1293] | `ZYDIS_ATTRIB_HAS_REP (1ULL << 28)`, `HAS_REPE (1ULL << 29)`, `HAS_REPNE (1ULL << 30)`, `HAS_LOCK (1ULL << 27)`, `HAS_SEGMENT_FS (1ULL << 41)`, `HAS_SEGMENT_ES (1ULL << 40)`, `HAS_ADDRESSSIZE (1ULL << 44)` [CITED: third_party/zydis/include/Zydis/SharedTypes.h:626-711, `#define` lines seen via grep] |
| `operand_width`, `address_width: u8` | `ZydisDecodedInstruction.operand_width/address_width` [VERIFIED: DecoderTypes.h:1270-1274 via grep of the field lines] | 16-bit forms, refuse 16-bit addressing |
| per-operand `mem_segment: u32` | `ZydisDecodedOperandMem.segment` [VERIFIED: DecoderTypes.h:134, read in context] | `fs:`/`es:` overrides |
| `flags_tested/modified/set0/set1/undefined: u32` | `ins.cpu_flags->tested/...` (`ZydisAccessedFlags`) [CITED: DecoderTypes.h:385-406, 1300 via grep] | Undefined-flag masks for the oracle; a cross-check that each lifted instruction writes exactly the flags Zydis says |
| `mnemonic_id: u32` (optional) | `ins.mnemonic` | Switch on the enum, not on strings (speed only) |
Bit positions of the flag masks: `ZYDIS_CPUFLAG_CF (1ul << 0)`, `PF (1ul << 2)`, `AF (1ul << 4)`, `ZF (1ul << 6)`, `SF (1ul << 7)`, `DF (1ul << 10)`, `OF (1ul << 11)` [CITED: DecoderTypes.h:282-314 via grep]. These equal EFLAGS bit positions, so the masks can be used directly with the `0x8D5` compare mask. Update the size assert and the Zig mirror test together.

## Chosen leaf functions (SC2, SC3)

| VA (linked) | Why | Inputs | Relocated refs |
|-------------|-----|--------|----------------|
| **0x00426E68** (21 bytes, `clue=call`) | Primary SC2/SC3 target: `shl eax,3; test edx,edx; jz; mov eax,[eax+0x5CED64]; ret; mov eax,[eax+0x5CED60]; ret` | eax ∈ {0..3} (in-bounds), edx ∈ {0, nonzero} | 2 HIGHLOW in code; reads DGROUP table `0x5CED60..` = `0xdc 0xdd 0xde 0xdf 0xe0 0xe0 0xe1 0xe2` (plain values, not relocated), so the result is base-independent and a missed code fixup reads the wrong address → diff |
| **0x0047694C** (72 bytes) | Flag coverage: `sub`, `and`, `cmp`/`jg`, `imul`, `sar 31`, `shl 16` → `sbb` consumes CF from `shl`, `add`/`sub`, `push`/`pop`, two `ret`s | eax, edx, ebx random + edge values | none (pure registers) |
| 0x00496F2C (52 bytes) | Optional third test: chained table reads (`[0x5CED98]`, `[eax+0x5CE4E4]`, `[eax*4+0x5CE35C]`) | eax small | 4 HIGHLOW |
[VERIFIED: `pe-recomp disasm` output and pefile data/reloc dump, this session]

Known output: produced at test time by `oracle32` running the original bytes at their VA (linked base) and, for the shifted-base run, the rebased bytes at the new base. Nothing derived from the game is committed.

## Common Pitfalls

### Pitfall 1: Poison-generating flags in emitted IR
**What goes wrong:** `nsw`/`nuw`/`exact`/`inbounds`/`nneg`/`disjoint`/`samesign` turn wrapping guest arithmetic into poison under optimisation.
**How to avoid:** Never emit them. The SC4 test greps lifter output (not optimised IR) for `\b(nsw|nuw|exact|inbounds|nneg|disjoint|samesign)\b`, plus the fast-math flags for Phase 5. LLVM 22 accepts all seven keywords [VERIFIED: probe P5], so each one is a real risk.
**Warning signs:** The optimised IR legitimately shows `nuw nsw` that LLVM inferred (seen in probe P3: `sub nuw nsw i32 65536, %4`). Do not run the grep on optimised output.

### Pitfall 2: Division is immediate UB in LLVM
**What goes wrong:** `udiv/sdiv` by zero, and `sdiv INT_MIN/-1`, are undefined behaviour, not poison. x86 `div`/`idiv` raise #DE for a zero divisor **and** whenever the quotient does not fit the destination.
**How to avoid:** Compute in i64 (`edx:eax`). Branch to a fault block when the divisor is 0, or (idiv) when the dividend is INT64_MIN and the divisor is -1. After dividing, fault when the quotient is out of range for i32 (or i8/i16 for the narrow forms). The fault block calls `llvm.trap` in Phase 4; Phase 9 turns it into a guest exception.

### Pitfall 3: Shift counts
x86 masks counts to 5 bits for 8, 16 and 32-bit operands alike. LLVM `shl` by ≥ the width gives poison. Mask with `& 31` first, then handle a masked count ≥ the width for 8/16-bit operands (result 0, or the sign for `sar`). A count of 0 changes nothing, flags included. `rcl/rcr` use count mod (width+1) for 8/16-bit operands.

### Pitfall 4: `musttail` constraints
The call must be immediately followed by `ret void`, with identical prototypes [VERIFIED: probe P1]. Keep every lifted function `void()`, and do not put any store after the tail call.

### Pitfall 5: `target triple` grep false positive, and the unavoidable warning
`zig cc` always prints `warning: overriding the module target triple ... [-Woverride-module]`, even when the `.ll` has no triple [VERIFIED: probe P1]. Add `-Wno-override-module`. The SC1 test must match `^target (triple|datalayout)` at line start. A plain substring grep hit my probe's own comment `; ... No target triple`.

### Pitfall 6: Allocas outside the entry block
mem2reg promotes only entry-block allocas. Emit all register and flag allocas first, then `br label %b_<start>`.

### Pitfall 7: Rebase sites in zero-fill sections or straddling ends
`pe32.rvaToOffset` returns null for sections without file bytes [VERIFIED: src/pe/pe32.zig:167-180]. Never silently skip such a site: the Windows loader would add delta to the zero-filled word. Refuse, or record it in the manifest as a runtime fixup. Phase 3 found `reloc_skipped=0` on thotd.

### Pitfall 8: Analysis coordinates vs. lift coordinates
If the analysis runs on the original image and the lift runs on the rebased one, every table entry and stored pointer differs by delta. Run the analysis on the rebased image (Pattern 5).

### Pitfall 9: Base range
The default 0x10000000 is fine for thotd (SizeOfImage ≈ 0xFE2000 from section RVAs up to 0xFE0000+0x1600). Thotd's win32hle "anywhere" allocator starts at `ANY_LO 0x10000000` [VERIFIED: guest_mem.c:143] and `SHIM_LO 0x7F000000` is reserved for synthetic import VAs [VERIFIED: guest_mem.c:145]. A pe-recomp image at 0x10000000 **inside thotd's host** would collide with its heap. That is one more reason the recomp32/thotd use stays at the linked base. Record this as a host constraint.

### Pitfall 10: Native oracle hazards
Running game bytes natively executes untrusted code. Use seccomp strict mode (only `read`/`write`/`exit`/`sigreturn`). musl's `printf` uses `writev` and its `exit` uses `exit_group`, and the kernel kills both under strict mode, so format with `snprintf` into a buffer and call `syscall(SYS_write)` and `syscall(SYS_exit)` [VERIFIED: probe P2b: first attempt killed (rc=137), raw-syscall version rc=0]. Map code pages with `MAP_FIXED_NOREPLACE` (0x100000).

### Pitfall 11: Stray game-derived file in the repo root
`/home/galib/recomp-builds/pe-recomp/output` is an untracked 3.4 MB `analyze` dump of thotd. It is not covered by `.gitignore` (which lists only `zig-out/`, `.zig-cache/`, `src/recomp/gen/`, `game/`) [VERIFIED: shell `cat .gitignore`, `git status`]. Phase 4 commits must not pick it up. Ask the user whether to delete it or ignore it.

### Pitfall 12: Flags across calls are part of the contract
pcrecomp hit real bugs when flags did not cross calls (an MSVC CRT `sin` helper returns ZF) [CITED: recomp_types.h:69-76 comment]. Always publish at `ret`/call/tail and decode after calls, even though most callers overwrite the flags straight away (DCE removes the decode then).

## Code Examples

Verified IR shapes (from the probe that matched the native CPU; `ir/lift.ll` in the session scratchpad):

```llvm
; Source: probe P1 (this session). No target triple / datalayout lines.
@g_eax = external global i32
@g_mem_base = external global i64
declare { i32, i1 } @llvm.usub.with.overflow.i32(i32, i32)
declare { i32, i1 } @llvm.ssub.with.overflow.i32(i32, i32)
declare i8 @llvm.ctpop.i8(i8)

; push ecx
  %t1 = load i32, ptr %esp
  %t2 = sub i32 %t1, 4
  %t3 = load i32, ptr %ecx
  %t4 = zext i32 %t2 to i64
  %t5 = getelementptr i8, ptr %mem, i64 %t4      ; no inbounds
  store i32 %t3, ptr %t5, align 1
  store i32 %t2, ptr %esp
; cmp edx, 0x7FFF ; jg
  %t6 = load i32, ptr %edx
  %t7 = call { i32, i1 } @llvm.usub.with.overflow.i32(i32 %t6, i32 32767)
  %t8 = extractvalue { i32, i1 } %t7, 0
  %t9 = extractvalue { i32, i1 } %t7, 1          ; CF
  %t10 = call { i32, i1 } @llvm.ssub.with.overflow.i32(i32 %t6, i32 32767)
  %t11 = extractvalue { i32, i1 } %t10, 1        ; OF
  store i1 %t9, ptr %cf
  store i1 %t11, ptr %of
  %t12 = icmp eq i32 %t8, 0
  store i1 %t12, ptr %zf
  %t13 = icmp slt i32 %t8, 0
  store i1 %t13, ptr %sf
  ; jg = !ZF & (SF == OF)
  %t14 = icmp eq i1 %t13, %t11
  %t15 = xor i1 %t12, true
  %t16 = and i1 %t15, %t14
  br i1 %t16, label %b_00476975, label %b_00476961
; sbb eax, edx (CF in)
  %d = sub i32 %a, %b
  %r = sub i32 %d, %cin32
  %lt = icmp ult i32 %a, %b
  %eq = icmp eq i32 %a, %b
  %eqc = and i1 %eq, %cin
  %cout = or i1 %lt, %eqc
; ret: esp += 4; flags out as FK_EFLAGS; registers out
  store i32 8, ptr @g_flag_k
  store i32 %packed, ptr @g_flag_a     ; pack(...) | 0x202
  store i32 0, ptr @g_flag_b
  store i32 %cf32, ptr @g_flag_cf
  ret void
; tail call to a known function start
  musttail call void @sub_0047694C()
  ret void
```

Codegen command (final flags for the spike):
```sh
zig cc -c -O2 -Wno-override-module [-target x86_64-linux-gnu] sub_XXXXXXXX.ll -o sub_XXXXXXXX.o
```

build.zig wiring (verified in a scratch project with Zig 0.17.1):
```zig
// Source: probe P4 (this session)
m.addCSourceFile(.{ .file = b.path("harness.c"), .flags = &.{} });
m.addCSourceFile(.{ .file = lifted_ll_lazy_path, .flags = &.{ "-O2", "-Wno-override-module" } });
```

Native oracle core (i386, seccomp strict, original bytes at their VA):
```c
/* Source: probe P2/P2b (this session) */
void *p = mmap((void *)(va & ~0xfffu), len_pages, PROT_READ|PROT_WRITE|PROT_EXEC,
               MAP_PRIVATE|MAP_ANONYMOUS|0x100000 /* MAP_FIXED_NOREPLACE */, -1, 0);
/* copy image sections, then: */
prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
__asm__ volatile("push %%ebp\n\tcall *%8\n\tpushf\n\tpop %%esi\n\tpop %%ebp"
   : "=a"(oa), "=b"(ob), "=c"(oc), "=d"(od), "=S"(of) : "a"(a), "b"(b), "c"(c), "d"(d), "m"(va)
   : "edi", "memory", "cc");
n = snprintf(buf, sizeof buf, "...\n", ...); syscall(SYS_write, 1, buf, n); /* ... */ syscall(SYS_exit, 0);
```
(The probe's oracle did not capture flags. Adding `pushf; pop` after the call is untested in this session but standard. Mark as [ASSUMED] until the first corpus run.)

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| Typed pointers (`i32*`) in textual IR | Opaque `ptr` only | LLVM 15–17 | Emit `ptr`; old syntax is rejected by LLVM 22 |
| `zext`, `or`, `icmp` without poison flags | `zext nneg`, `or disjoint`, `icmp samesign`, `gep inbounds nuw`, `trunc nuw/nsw` exist | LLVM 18–20 | More poison flags to ban (probe P5) |
| pcrecomp: lift to C with lazy flag triple and `volatile` memory | Lift to IR with SSA flags, non-volatile memory, DCE | This project | Flags cost only at boundaries |
| Zig links LLVM as a library | Zig moving to a Clang process dependency | Zig 0.17 roadmap | Text `.ll` stays the stable interface |

## Probes run this session (scratchpad, not in the repo)

| ID | What | Result |
|----|------|--------|
| P1 | Hand-lifted thotd 0x0047694C in the proposed recomp32 IR shape, plus a `switch` + `musttail` + plain-call function; `zig cc -c -O2` | Compiles for x86_64-linux, aarch64-linux, aarch64-linux-android, x86_64-windows-gnu. `musttail` with mismatched prototypes is rejected. The triple-override warning appears without `-Wno-override-module` |
| P2 | `zig cc -target x86-linux-musl` program maps the original 72 bytes at 0x0047694C and calls them with chosen registers | Runs on this kernel (IA32 emulation present); output = reference |
| P2b | Same, under `SECCOMP_MODE_STRICT` | `printf`/`exit` killed (rc 137); `snprintf` + `syscall(SYS_write/SYS_exit)` works (rc 0) |
| P1+P2 | C harness (recomp32 globals, guest stack via `g_mem_base`, pushes `0xDEAD0000`) runs the lifted IR on the same 2000 fixed-seed inputs as P2 | **IDENTICAL** output (eax, ebx, ecx, edx); esp balanced (+4) |
| P3 | `-O2` optimised IR and objdump of P1 | All intermediate flags removed; only exit-published flags remain (2 `popcnt`); object byte-identical across two compiles |
| P4 | `zig build-exe harness.c lift.ll` and `build.zig` `addCSourceFile(.ll, flags)` | Both build and match the reference |
| P5 | IR using `or disjoint`, `zext nneg`, `icmp samesign`, `gep inbounds nuw`, `udiv exact`, `trunc nuw nsw` | All accepted by LLVM 22.1.8 → all must be banned in lifter output |

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | `pushf; pop` right after the oracle's `call` captures the callee's flags faithfully for the corpus | Code Examples / Validation | Flag comparisons in the corpus would be meaningless. Verify with a known instruction (`stc; ret` → CF=1) in the first corpus task |
| A2 | Fall-through into another function start should be lowered as a tail call (rather than duplicated) | Pattern 1 | Code-size or semantic difference only if Phase 3's start is wrong. Either choice is correct when the start is real |
| A3 | Undefined flags can take any deterministic value as long as the oracle masks them | Pattern 3 | Phase 7's Unicorn compare may need the same masks. Use Zydis `undefined` masks in both |
| A4 | `--function` takes the linked (original) VA | Pattern 5 | A UX choice only; the manifest records both |
| A5 | `es:` overrides can be treated as flat unless the function writes `es` | Instruction Coverage | Wrong results in the few thotd routines that load `es` (0x0058D5xx). These are refused, so the risk is only that they cannot be lifted yet |
| A6 | Refusing `lock`-prefixed instructions is acceptable for Phase 4 (thotd shows one `lock add`, likely in data) | Instruction Coverage | One function cannot be lifted until it is decided |
| A7 | The `[image] base` config key (new table) is the right place for the per-game base; config currently rejects unknown tables [VERIFIED: src/config/config.zig:129-131] | Pattern 5 | Needs a config.zig change and a test, which is in scope for RT-01's "configurable per game" |
| A8 | The CC-verdict deferral recorded in STATE ("verdict deferred to Phase 4") can move to Phase 9, because the recomp32 profile passes every register through globals and needs no convention | User Constraints | If the user expected a verdict line in Phase 4, add a small task that prints `cc=watcom-register` evidence from the CC counts |

## Open Questions

1. **What is the "default profile" for base 0x10000000?**
   - What we know: SC5 requires only recomp32, used at the image's own base for thotd. RT-01 requires rebasing to a chosen base (default 0x10000000) and a shifted-base test.
   - What's unclear: whether a non-recomp32 profile exists in Phase 4. The roadmap names only one.
   - Recommendation: one profile (recomp32 interface) in Phase 4. The base is an independent option. The shifted-base test runs recomp32-shaped IR at 0x10000000 and 0x20000000 in pe-recomp's own test harness (not thotd's host; see Pitfall 9).
2. **Where do lifted outputs go by default?**
   - What we know: Phase 1 D-08 says `src/recomp/gen/`, which is gitignored.
   - Recommendation: default `--out src/recomp/gen/`; tests use a `b.addOutputDirectoryArg`/temp dir.
3. **Stray `output` file in the repo root** (Pitfall 11): delete it, or add it to `.gitignore`? This is the user's call.
4. **Should RT-01's "whole guest range must be reservable at startup, otherwise the tool stops and names the range" be enforced in Phase 4?**
   - It is a runtime check, and pert comes in Phase 11. Recommendation: the test harness implements it (reserve 4 GB with `MAP_NORESERVE`; if a fixed host placement is requested, use `MAP_FIXED_NOREPLACE` and print the range on failure). Record the base in the manifest. pert takes over the check later.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| zig | build, `zig cc` | ✓ | 0.17.1 | — |
| `zig cc -target x86-linux-musl` + kernel IA32 emulation | native oracle | ✓ | probe P2 ran | If missing on another machine: skip oracle steps (build option), keep the IR-only tests |
| thotd.exe (user-supplied) | env-gated SC2/SC3 tests | ✓ | `/home/galib/recomp-builds/thotd-recomp/game/thotd.exe` | Synthetic fixture PE covers the mechanism in CI |
| objdump | optional asm inspection (flag cost measurement) | ✓ | system | `zig cc -S` |
| Python unicorn | — | ✗ | — | Not needed (native oracle) |
| Capstone (Python, thotd venv) | research scans only | ✓ | 5.0.7 binding | Not used by the product or tests |
| system clang 23.1.5 | — | present but must not be used | — | — |

**Missing dependencies with no fallback:** none.

## Validation Architecture

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Zig built-in `test` blocks (Zig 0.17.1) plus build.zig run steps for the C harness/oracle |
| Config file | `build.zig` (`unit_tests` line 84, `oracle_tests` line 151, `test` step line 167) [VERIFIED: build.zig read this session] |
| Quick run command | `zig build test` |
| Full suite command | `zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe` |
| Estimated runtime | Unit tests: seconds. Each env-gated lift: about 6 s of analysis (`analyze` thotd measured 5.96 s, Debug build) + `zig cc` ≈ 1 s |

### Phase Requirements → Test Map
| Req / SC | Behavior | Test Type | Automated Command | File Exists? |
|----------|----------|-----------|-------------------|-------------|
| LIFT-01 / SC1 | `lift --function` writes `sub_XXXXXXXX.ll`; no line matches `^target (triple\|datalayout)`; unsupported instruction → exit 1 naming the VA and mnemonic, no file | unit (in-process lift of a synthetic fixture to a buffer) + CLI test | `zig build test` | ❌ Wave 0 |
| LIFT-01 / SC1 | Every Phase 4 instruction form matches the CPU: corpus snippets (`<insn>; ret`, our own bytes) lifted → harness vs `oracle32` on fixed-seed random + edge inputs (0, 1, 0x7fff, 0x8000, 0xffff, 0x7fffffff, 0x80000000, 0xffffffff; shift counts 0, 1, 31, 32, 33; zero divisor expected to fault); compare eax..edi, esp delta, flags & ~undefined & 0x8D5 | integration (build.zig run steps) | `zig build test` (oracle steps on x86_64-linux hosts; option `-Dnative-oracle=false` to skip) | ❌ Wave 0 |
| SC2 | thotd 0x00426E68 and 0x0047694C at the linked base: lifted output == oracle output (original bytes) | integration, env-gated | `zig build test -Dgame=...` | ❌ Wave 0 |
| RT-01 / SC3 | Rebase: unit tests on a fixture PE with known HIGHLOW sites (delta applied, ImageBase patched, refusals: other reloc type, not-file-backed site, unaligned base, > 4 GB, no reloc dir); manifest has `linked_image_base=` and `original_image_base=` | unit | `zig build test` | ❌ Wave 0 |
| RT-01 / SC3 | Shifted-base: 0x00426E68 lifted at 0x10000000 and at 0x20000000, harness loads each `image.exe`; both outputs identical to each other and to the oracle. Negative control: a test that skips one fixup must produce a diff (proves the test can fail) | integration, env-gated (+ synthetic fixture version in CI) | `zig build test -Dgame=...` / `zig build test` | ❌ Wave 0 |
| SC4 | Grep of lifter output (synthetic corpus + thotd functions when gated) for `\b(nsw\|nuw\|exact\|inbounds\|nneg\|disjoint\|samesign)\b` finds nothing | unit | `zig build test` | ❌ Wave 0 |
| SC5 | Output declares exactly the recomp32 externs (`g_eax..g_edi`, `g_mem_base` i64, `g_flag_k/a/b/cf`, `g_cur_func`) and defines `void @sub_XXXXXXXX()`; the harness that links it defines the globals with the C types from `recomp_types.h`; a link-only check compiles a `.c` that includes a copy-free prototype list and calls `sub_X` | unit (string checks) + integration (link) | `zig build test` | ❌ Wave 0 |
| Determinism | Lift the same function twice → byte-identical `.ll` and manifest; `zig cc` twice → identical `.o` | unit + integration | `zig build test` | ❌ Wave 0 |
| Flag decision | Lift a function with a hot loop (e.g. thotd 0x0044343C memset-style loop); `zig cc -S -O2`; loop body has no flag materialisation for unread flags; record per-exit cost in the plan SUMMARY | manual-measure (scripted) | `zig cc -S -O2 ...` + grep | ❌ Wave 0 |

### Sampling Rate
- **Per task commit:** `zig build test`
- **Per wave merge:** `zig build test -Dgame=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe`
- **Phase gate:** full suite green before `/gsd-verify-work`

### Wave 0 Gaps
- [ ] `test/lift/harness.c`: recomp32 test host (globals, 4 GB `MAP_NORESERVE` reserve, PE section loader for `image.exe`, fixed-seed RNG, `RECOMP_RETADDR` push, prints registers + `g_flag_a`)
- [ ] `test/lift/oracle32.c`: i386 oracle (maps the image or a snippet at its VA, seccomp strict, raw syscalls, `pushf` capture)
- [ ] `test/lift/corpus.zig` (or a table in `src/lift/`): synthetic instruction snippets + a fixture PE builder using `pe32.build` (our own bytes; committable)
- [ ] build.zig: `-Dnative-oracle` option; steps: run `pe-recomp lift` → `addCSourceFile(.ll)` → run harness → compare with the oracle's stdout (`Run.expectStdOutEqual`, or a tiny Zig compare step)
- [ ] Shim/decoder extension with an updated size test

## Security Domain

`security_enforcement: true`, ASVS level 1 [VERIFIED: .planning/config.json]. Attack surface: an untrusted PE file in, generated text out, and (tests only) native execution of game bytes.

### Applicable ASVS Categories
| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | no | — |
| V3 Session Management | no | — |
| V4 Access Control | no | — |
| V5 Input Validation | yes | Bounds-checked PE parsing (existing `pe32`/`relocs` u64 checks); rebase refusals (Pattern 5); `--function` must be a decoded function start inside an executable section; `--base` parse + alignment + range checks; output paths built only from VA hex (no input-derived names) |
| V6 Cryptography | minimal | `input_sha256` in the manifest via `std.crypto.hash.sha2.Sha256` (integrity label only; never hand-roll) |
| V12 Files/Resources | yes | Never write into the game folder; write to temp + rename; refuse an `--out` that resolves inside the input folder |

### Known Threat Patterns
| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Malformed `.reloc` drives out-of-bounds writes during rebase | Tampering | Reuse `walkBlocks` checks; also check `off + 4 <= file.len` and the section end before each patch |
| Decoder text injected into `.ll` comments breaks or alters IR | Tampering | Emit only numbers and fixed tokens; sanitise comment text to printable ASCII without newlines (or omit text) |
| Native oracle runs hostile code | Elevation | Separate process, seccomp strict before the first guest instruction, only functions the lifter accepted (no `int`/`syscall`/`sysenter`/far control), env-gated |
| Huge SizeOfImage / section sizes exhaust memory in the harness | DoS | `MAP_NORESERVE` 4 GB reserve; map only file-backed sections; cap per-section copy at the file size |
| Game-derived artifacts committed | Information disclosure (legal) | Outputs only under gitignored `src/recomp/gen/` or the build cache; Pitfall 11 |

## Sources

### Primary (HIGH confidence)
- Local probes P1–P5 (Zig 0.17.1 / LLVM 22.1.8, this machine), scratchpad `ir/`, `p32/`.
- `third_party/pcrecomp/runtime/recomp32/recomp_types.h` (thotd-recomp tree): register globals, ADDR, FK kinds, EFLAGS packing, RECOMP_CALL/ITAIL/ENTER/BACKEDGE, RECOMP_RETADDR. Read with the Read tool.
- `third_party/pcrecomp/tools/lift/lift32.py` lines 540–809, 1596–1780 (flag capture, call/ret/jmp lowering), `generate.py` 560–609 (back edges, push-ret idioms). Read only, not copied.
- `third_party/pcrecomp/runtime/win32hle/guest_mem.c` 1–200 (based 4 GB reservation, ANY_LO/SHIM_LO), `host_lite.c` 380–439 (`hle_call_guest`, yield hook).
- thotd generated C `src/recomp/gen/recomp_0005.c` (function prologue/epilogue shape, `_ljump`, alias stub), `recomp_dispatch.c` (table, `recomp_entry_va = 0x0057ABF2u`).
- pe-recomp sources read: `src/x86/decode.zig`, `zydis_shim.{c,h}`, `src/main.zig`, `build.zig`, `src/analyze/discover.zig` (1–215, 384–783), `src/pe/relocs.zig` (1–200), `src/pe/pe32.zig` (100–269), `src/config/config.zig` (10–29, 100–131).
- `pe-recomp inspect`/`disasm`/`analyze` on thotd.exe (this session).

### Secondary (MEDIUM confidence)
- Zydis header defines (`SharedTypes.h`, `DecoderTypes.h`) seen via grep of the definition lines.
- LLVM LangRef semantics (UB of `udiv`/`sdiv` by zero, poison from `nsw`/`nuw`/`inbounds`, mem2reg entry-block rule) [CITED: https://llvm.org/docs/LangRef.html]. Not fetched this session; behaviour partly confirmed by probes.

### Tertiary (LOW confidence)
- Reachable-instruction histogram: recursive descent with Capstone from Phase 3 starts. Includes some data decoded as code (BCD, `verr`, `arpl` hits), so rare-mnemonic counts are approximate.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH (no new dependencies; toolchain behaviour probed)
- IR shape and recomp32 contract: HIGH (read in source, probe matched the CPU)
- Flag decision: HIGH for "eager i1 is optimised away" (probe P3); MEDIUM for the per-exit cost on real hot loops (to be measured)
- Instruction priorities: MEDIUM (histogram includes some data noise)
- Plan split: MEDIUM (recommendation below)

**Suggested plan split (planner's discretion):**
1. Spike + shim extension: minimal lifter path (mov/push/pop/add/cmp/jcc/ret) on a synthetic fixture → real `.ll` → `zig cc -c -O2 -Wno-override-module` → harness + oracle wiring (the roadmap's "first plan task").
2. Rebase + manifest + `[image] base` config + rebased `image.exe` (RT-01 unit tests).
3. CFG + IR builder + recomp32 profile (entry, exit, call, tail, switch, indirect resolve, back-edge yield).
4. Instruction semantics bulk (arithmetic, logic, shifts/rotates, mul/div with faults, setcc, flag ops, strings) with the per-instruction oracle corpus.
5. thotd SC2/SC3 (0x00426E68, 0x0047694C), shifted-base test with negative control, SC4 grep, determinism, flag-cost measurement on a hot loop.

**Research date:** 2026-12-17
**Valid until:** 2027-01-16 (stable domain; re-check if Zig moves to 0.18 / LLVM 23)

