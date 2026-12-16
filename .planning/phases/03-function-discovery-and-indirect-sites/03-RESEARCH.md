# Phase 3: Function discovery and indirect sites - Research

**Researched:** 2026-12-16
**Domain:** Static x86 function discovery, jump-table recovery and indirect-site classification over a PE32 code section (Zig tool, Zydis decoder)
**Confidence:** MEDIUM (measurements and code facts HIGH; three clue-rule interpretations need a user decision, see Open Questions)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

- **D-01:** A function start comes from four clues: the entry point, config seeds (`seeds` in the per-game config), the target of a direct `call`, and an address stored as data that a relocation marks. Each function records which clue found it. — **Reversibility:** reversible.
- **D-02:** A call or pointer whose target lands outside `.text` (for example in DGROUP or another data section) is rejected, not treated as a function. It is listed in the output with its address and the reason, so it can be checked.
- **D-03:** A direct `jmp` whose target is a function start counts as a tail call, and the target is treated as its own function start. A `jmp` is not a clue on its own otherwise.
- **D-04:** A run of 16 or more `jmp rel32` slots in a row, each landing in code, is a thunk table. Each slot is a function start. — **Reversibility:** reversible.
- **D-05:** Jump tables and constants inside `.text` are found from the relocation list (runs of addresses stored as data) and from reading the table behind an indirect `jmp`. Their bytes are excluded from decoding. — **Reversibility:** reversible.
- **D-06:** A table is read from its start until the first entry that is not a code address. Each table is reported as one line with its address and entry count (for example `table at 0x... entries=5`).
- **D-07:** When a byte run could be either code or a table, the tool treats it as data and reports it. Missing a little code is preferred over decoding a table as instructions.
- **D-08:** A location referenced only by a data-style operand (a float or string constant) is excluded from decoding. The config's skip ranges can exclude more.
- **D-09:** Only the table form `jmp [table + idx*4]` is resolved. Its targets are the table's entries, read per D-06. — **Reversibility:** reversible.
- **D-10:** Every other indirect call or jump (`call eax`, `call [mem]`, `jmp eax`) is listed as unresolved. Each line gives the address, the instruction and the reason. Nothing is dropped silently.
- **D-11:** The entry count for a resolved table comes from the read-until-non-code rule in D-06, not from a bounds check. Each count is reported with its site.

### the agent's Discretion

These were not discussed. The defaults below are recommendations and can be changed during planning.

- `analyze` output shape: one line per function (`0x<VA> size=<n> clue=<name>`) followed by a total count, with unresolved sites and tables printed after it. A summary file is not needed for this phase.
- Calling-convention evidence (ANL-03 is not in this phase's requirements): only record counts of registers written before each `call` at call sites. Decide the summary format when Phase 4 needs it.
- External code map: not accepted as a required input. Revisit only if discovery misses functions that matter in practice.

### Deferred Ideas (OUT OF SCOPE)

- **Ghidra or other external code maps** — not an input in this phase (see discretion). Revisit only if discovery misses functions in practice.
- **Runtime-observed indirect targets** (the observe approach in the recomp-toolkit project) — needs the running game and the Linux runtime; belongs in a later phase.
- **Resolving register-based indirect sites** beyond the table form (D-09 excludes them) — later phase if needed.
- **Calling-convention summary output** (ANL-03 is not a Phase 3 requirement) — Phase 4 or later.

</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| ANL-01 | Toolkit finds functions from entry points, seeds and call targets | Clue pipeline (D-01..D-04) on the decoded code section; `src/config/config.zig` supplies `entry_points` and `seeds`; `src/pe/relocs.zig` supplies data-pointer clue sites (needs a new site iterator, see Pitfall 4) |
| ANL-02 | Toolkit resolves jump tables and indirect call/jump sites, or reports each one as unresolved | D-05..D-11: table-form `jmp [table+idx*4]` resolved; every other indirect site unresolved with address, instruction and reason. Requires exporting operands from the decoder shim (Pitfall 1) |

Success criteria from the phase description (1-4) map to the same pipeline; SC4 conflicts with the discretion section (Open Question 2).
</phase_requirements>

## Summary

Phase 3 adds an `analyze` command that finds functions in the thotd code section, lists every indirect call or jump, and reports jump tables. The locked decisions are implementable, but the repo is not ready for them in three places, and each one blocks a planner task directly.

First, the decoder wrapper does not expose operands. `pe_insn` carries mnemonic, ISA, category and formatted text only (`src/x86/zydis_shim.h:13-21`). The shim already builds the operand array `ops[ZYDIS_MAX_OPERAND_COUNT]` and passes it to the formatter (`src/x86/zydis_shim.c:37`, `:73`), but never copies operand fields out. Without them, `jmp [table + idx*4]` cannot be told apart from `jmp eax` except by parsing text, which is fragile. Second, `relocs.zig` counts HIGHLOW sites per section but cannot enumerate their addresses (`src/pe/relocs.zig:66-125`), and the data-pointer clue (D-01) and table runs (D-05) both need the addresses. Third, `analyze` is currently a reserved name (`src/main.zig:26`, `.handler = null`).

Measurements on the real game (thotd, `BEGTEXT` = the only executable section) show the scale. There are 50,632 HIGHLOW sites, of which 3,966 in code hold code addresses and 1,671 in data hold code addresses (the data-pointer clue). Stride-4 runs of relocated code addresses in code (the jump-table signature) number 162, with 1,478 entries. Raw byte patterns for indirect calls and jumps that D-10 must list as unresolved come to roughly 1,470 hits, so the unresolved list will be large and the output must be built for that. The thunk-table rule (D-04) fires zero times on thotd.

**Primary recommendation:** Extend the decoder shim to export operand fields, add a relocation-site iterator, then build discovery in this fixed order: relocation-run tables and data pointers first (they need no decoding), then recursive descent from entry, seeds and decoded direct calls, with decoded `jmp [table+idx*4]` adding tables during descent. Use sorted sets for all output (BLD-02).

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Read relocation sites and table runs | PE reader (`src/pe/relocs.zig`) | — | Relocation list is a PE-format input; no decoding needed |
| Decode instructions and expose operands | x86 decoder wrapper (`src/x86/zydis_shim.c`, `decode.zig`) | — | Only the decoder knows Zydis operand layout |
| Function start clues, descent, table exclusion | Analysis module (new, `src/analyze/`) | Decoder wrapper | Pure logic over decoded instructions and PE layout |
| Table reads (D-06) and indirect classification (D-09/D-10) | Analysis module | — | Reads section bytes through the PE reader |
| Config seeds, entry points, skip ranges | Config (`src/config/config.zig`) | — | Already parsed in Phase 1/2 |
| Output lines and totals | CLI command (`src/analyze.zig`, dispatched from `src/main.zig`) | — | Same pattern as `inspect` and `disasm` |

## Standard Stack

### Core

| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| Zydis (already vendored) | 4.1.1 with Zycore 1.5.2 | Decoding and operand/branch-target calculation | Phase 2 D-01 decision; vendored under `third_party/zydis`. `ZydisCalcAbsoluteAddress` is declared at `third_party/zydis/include/Zydis/Utils.h:75-76` (`ZyanStatus ZydisCalcAbsoluteAddress(const ZydisDecodedInstruction* instruction, const ZydisDecodedOperand* operand, ZyanU64 runtime_address, ZyanU64* result_address);`) and documented for relative `IMM` operands such as `JMP`, `CALL` (Utils.h:69-70) |
| Zig 0.17.1 | 0.17.1 (`/usr/bin/zig`, confirmed by `zig version`) | Tool language | Project constraint (AGENTS.md) |

### Supporting

| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| Capstone | 5.0.9 (test oracle only) | Cross-check of decoded operands | Test code only; never linked into the product (Phase 2 D-01) |

### Alternatives Considered

| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Zydis operand export | Parse `text` from the formatter | Rejected: text layout depends on formatter and breaks on `cs:` and negative displacements (see `disasm32.py:275-280` for the reference's regex pain) |
| Operand export in the shim | Decode twice with Capstone in the product | Rejected by Phase 2 D-01 and the "no Capstone in product" check |

**Installation:** none. No external packages are added this phase.

**Version verification:** Zydis 4.1.1 is already pinned and vendored; the checks in this phase are in-repo. No registry lookup is needed.

## Package Legitimacy Audit

No external packages are installed by this phase. The only dependency is the already-vendored Zydis 4.1.1 (Phase 2). No `checkpoint:human-verify` install gate is needed.

## Architecture Patterns

### System Architecture Diagram

```
 game.exe (read-only)
    │
    ▼
 pe32.readLayout ──► sections, dirs, image_base, entry_rva
    │                    │
    │                    ▼
    │             code section = the one with IMAGE_SCN_MEM_EXECUTE
    │             (effectiveSectionSize, raw size when vsize == 0)
    │
    ├──► relocs (NEW site iterator) ──► HIGHLOW sites (RVA, stored value)
    │                                       │
    │                    ┌──────────────────┴──────────────────┐
    │                    ▼                                     ▼
    │       [A] stride-4 runs of code-address        [B] data sites holding
    │           words in code = table candidates          code addresses
    │           (D-05), bytes excluded from decode       (D-01 clue: reloc data pointer)
    │                    │                                     │
    ▼                    ▼                                     │
 config (entry, seeds, skip)                                   │
    │                                                          │
    ▼                                                          │
 [C] recursive descent over decoded instructions ◄─────────────┘
    │   decoder shim exports operands (NEW)
    │   - fall-through, jcc, direct jmp (D-03 rule)
    │   - direct call target ──► clue "call" (rejected if outside code, D-02)
    │   - jmp [table+idx*4] ──► D-06 table read ──► adds table entries
    │   - E9 slot run ≥16 (D-04) ──► thunk starts
    │   - call/jmp anything else ──► unresolved line (D-10)
    │
    ▼
 sorted output: functions (VA, size, clue) · rejected targets · tables (VA, entries)
                · resolved sites (targets) · unresolved sites (VA, insn, reason) · totals
```

### Recommended Project Structure

```
src/
├── analyze.zig            # `analyze <exe>` handler and output printing (new)
├── analyze/
│   ├── discover.zig       # clue pipeline, function set, rejection reasons (new)
│   └── tables.zig         # D-05/D-06 table runs and reads (new)
├── pe/
│   └── relocs.zig         # ADD: highlow site iterator (existing file)
└── x86/
    ├── zydis_shim.c/.h    # ADD: operand export (existing file)
    └── decode.zig         # ADD: operand accessors; update size test (existing file)
```

### Pattern 1: Operand export through the existing shim

**What:** Extend `pe_insn` with a fixed-size operand array copied from `ops[]`, so Zig can read type, register, memory and immediate fields without parsing text.
**When to use:** Every indirect-site check and every direct branch target.
**Example:**
```c
/* Source: third_party/zydis/include/Zydis/DecoderTypes.h:125-161 (mem fields),
   :175-194 (imm fields); Utils.h:75-76 (ZydisCalcAbsoluteAddress). Sketch only. */
ZyanU64 target;
if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins, &ops[0], va, &target))) {
    out->branch_target = (uint32_t)target;   /* truncate to 32 bits */
}
```
Struct field names quoted from `DecoderTypes.h`: `base`, `index`, `scale`, `disp` (with `has_displacement` and `value`) for `mem`; `is_relative` and `value` for `imm`. Operand type constants `ZYDIS_OPERAND_TYPE_MEMORY` and `ZYDIS_OPERAND_TYPE_IMMEDIATE` are at `SharedTypes.h:216` and `:224`.

### Pattern 2: Clue pipeline in fixed order

**What:** Build the table map from relocation runs first (no decoding needed), then descend from starts, then take each clue in a fixed order.
**When to use:** Always, so that output does not depend on iteration order.
**Why:** The reference does the same: it notes an incremental fixpoint and an "interior" byte map so that decoding never walks into table bytes (`third_party/pcrecomp/tools/disasm/disasm32.py:965-1011`, the `interior` bytearray and `owner` map). Phase 3 needs the same exclusion map for D-05.

### Anti-Patterns to Avoid

- **Raw `E8`/`E9` byte scan as the call clue.** Raw `E8` hits are 21,953 in the code section; decoded `call` instructions in the Phase 2 linear sweep are 19,481 (`02-05-SUMMARY.md:112`, `control call=19481`). The raw scan over-counts because the byte also appears inside other instructions and data. Use decoded direct calls from descent (see Open Question 5).
- **Using the entry point as a Watcom prologue signal.** Phase 2 found zero `push ebp; mov ebp, esp` sequences (CONTEXT.md specifics; measured this session: `prologue_55_8BEC_hits 0`). Do not add prologue matching.
- **Naming the code section `.text`.** thotd's code section is `BEGTEXT`. Use the executable flag.
- **Reading a table without bounds.** Table reads must stop at the section end, not run into the next section.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| Direct branch target from a relative operand | Manual `ip + len + rel` math | `ZydisCalcAbsoluteAddress` (Utils.h:75-76) | Handles relative `IMM` and wraps correctly |
| Absolute memory operand address | Manual sign handling | `ZydisCalcAbsoluteAddress` on `MEM` absolute operand; truncate displacement to 32 bits (Utils.h:72-73: "The displacement needs to get truncated and zero extended") | Negative displacements above 2 GB are real (reference notes comctl32's `[eax*4 - 0x401644B9]`, `disasm32.py:275-280`) |
| Relocation block walking | New parser | Extend `relocs.zig` `countRelocations` loop | Existing bounds checks (`relocs.zig:87-92`) already reject malformed blocks |
| Section-by-RVA lookup | New lookup | `pe32.sectionForRva` (`pe32.zig:183-191`) and `pe32.rvaToOffset` (`pe32.zig:169-180`) | Already handle zero-fill and Watcom sizes |
| Deterministic ordering | Hash-map iteration | Sort all output by VA (BLD-02) | Hash iteration order is not stable |

**Key insight:** Every primitive Phase 3 needs exists in the repo or in Zydis, except the operand export and the relocation-site iterator. Writing a second decoder or a text parser would be the wrong trade.

## Common Pitfalls

### Pitfall 1: The shim does not export operands
**What goes wrong:** Indirect classification is done by string matching on `text`, which breaks on `cs:` prefixes, negative displacements and register forms.
**Why it happens:** `pe_insn` only has mnemonic, ISA, category and `text` (`zydis_shim.h:13-21`).
**How to avoid:** Add an operand array to `pe_insn` (copy type, register, mem base/index/scale/disp, imm value and is_relative). Update the size guard in two places: `static_assert(sizeof(struct pe_insn) == 196, ...)` at `zydis_shim.c:10`, and the test `test "@sizeOf(Insn) == 196"` at `decode.zig:15-18`. Both change together; `Insn` is an `extern struct` mirror and must match the C layout byte for byte.
**Warning signs:** A build error at the `static_assert`, or a Zig `Insn` that reads garbage operands because field offsets differ.

### Pitfall 2: The code section is `BEGTEXT`, not `.text`
**What goes wrong:** Code lookup by name finds nothing, or wrongly treats data as code.
**Why it happens:** D-02 and the phase text say `.text`, but the Watcom linker names the code section `BEGTEXT` (`inspect` output: `section=BEGTEXT vsize=0 (using raw 0x187000) rva=0x10000 offset=0x400`).
**How to avoid:** Select the code section with `pe32.isExecutable` (`pe32.zig:194-196`: `return (characteristics & 0x20000000) != 0; // IMAGE_SCN_MEM_EXECUTE`). Size it with `pe32.effectiveSectionSize` (`pe32.zig:158-160`), because `vsize=0` and the size falls back to the raw size `0x187000`.
**Warning signs:** The code range printed as empty, or `0x00410000` treated as outside code.

### Pitfall 3: Relocation values are linked-base absolute addresses
**What goes wrong:** Data-pointer and table clues compare a stored value against the wrong range.
**Why it happens:** The stored value is the link-time VA (ImageBase plus RVA). thotd has ImageBase `0x00400000` (`pe32.zig:285` default; `inspect` prints `image image_base=0x00400000`).
**How to avoid:** Compare stored values against `image_base + section.virtual_address` through `image_base + section.virtual_address + effectiveSectionSize`. Keep the linked base in the comparison, not a constant, because Phase 4 rebases.
**Warning signs:** Zero data pointers found in a binary that has 1,671 of them.

### Pitfall 4: Relocation sites are not enumerable yet
**What goes wrong:** The D-01 data-pointer clue and the D-05 table runs cannot be computed, because `countRelocations` only tallies counts (`relocs.zig:105-115`).
**How to avoid:** Add an iterator or a `[]u32` of HIGHLOW site RVAs, reusing the same block loop and bounds checks. Add a test that the count from the new API equals `highlow_total` (`relocs.zig:303`, `50632` on thotd).
**Warning signs:** A count mismatch between `inspect` (50632) and `analyze`.

### Pitfall 5: D-03 as written adds no new starts
**What goes wrong:** Tail-only functions are never found.
**Why it happens:** D-03 says a `jmp` target is a function start if it is "a function start", which is already true when a start exists, so the rule adds nothing. The reference adds `jmp rel32` targets as starts, because the E8-only pass missed 7,331 real functions on one MSVC binary, 89% of them reached only by `jmp` (`disasm32.py:723-728`).
**How to avoid:** Decide the rule (Open Question 1). The planner should not implement D-03 literally without the user's answer.
**Warning signs:** Tail-only functions show as unresolved instead of functions.

### Pitfall 6: Table reads can run past the table
**What goes wrong:** A table with no bounds check merges into the next table or into code whose dword values happen to be code addresses.
**Why it happens:** D-06 reads until the first non-code entry and has no cap (D-11 explicitly drops the bounds check). The reference uses `limit=256` (`disasm32.py:242`) and also tolerates misses (Open Question 3).
**How to avoid:** Stop at the section end at minimum. Recommend a cap (Open Question 3). Report a table reaching the cap so it is visible.
**Warning signs:** A table line with `entries=256`, or two table lines whose ranges overlap.

### Pitfall 7: Bytes of a table must not be decoded as code
**What goes wrong:** D-05's exclusion is ignored and table words are decoded as instructions, creating bogus functions and bogus unresolved sites.
**How to avoid:** Build the table map from relocation runs before descent (Pattern 2), and keep a per-byte "data" map checked before each decode step, like the reference's `interior` map (`disasm32.py:965-1011`).

### Pitfall 8: `jmp [table+idx*4]` displacement is 32-bit but signed in Zydis
**What goes wrong:** A table above 2 GB, or an address above `0x7FFFFFFF`, gets a negative displacement and reads the wrong address.
**How to avoid:** Use `ZydisCalcAbsoluteAddress` (it handles the truncation, Utils.h:72-73), then cast to `uint32_t`.

### Pitfall 9: Output size on thotd
**What goes wrong:** Per-site unresolved lines for roughly 1,470 raw hits (with some false matches) make the output long.
**How to avoid:** Keep the one-line-per-site contract (D-10). Put totals first in each category so a reader can scan. The discretion section already fixes this shape.

## Code Examples

### Operand fields available to read (verbatim from the vendored header)

`third_party/zydis/include/Zydis/DecoderTypes.h`, lines 125-161 (`ZydisDecodedOperandMem`): fields `type`, `segment`, `base`, `index`, `scale`, and `disp` (a struct with `has_displacement` and `value`). Lines 175-194 (`ZydisDecodedOperandImm`): `is_signed`, `is_relative`, and `value` (union with `u` and `s`). Lines 199-253 (`ZydisDecodedOperand`): `type` and a union with `reg`, `mem`, `ptr`, `imm`.

### Indirect classification rule (planning sketch, not yet code)

```
for each decoded insn with mnemonic in {call, jmp}:
    op = operands[0]
    if op is IMMEDIATE and is_relative:      -> direct: target = ZydisCalcAbsoluteAddress
    elif op is MEMORY and mnemonic == "jmp"
         and index != none and scale == 4 and base == none:
                                             -> table form: resolve per D-06, entries = count
    else:                                    -> unresolved, reason = <form>
```
Reason strings are the planner's choice (Open Question 6). The register-none constant is not read this session; check the Zydis `Register.h` enum name before writing the comparison.

### Table run from relocations (measured, see Measurements)

A run is a sequence of relocated HIGHLOW sites in the code section, each 4 bytes after the last, whose stored value is a code address. Runs of 4 or more are the jump-table signature; all 162 measured runs on thotd are 4 or longer.

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| Text-parsing decoder output | Typed operand export from the decoder | Zydis 4.x operand API | Use `ops[]` fields; avoid text |
| Prologue matching for function starts | Clue set from entry, seeds, calls and relocation data | Project decision, Phase 3 CONTEXT | No prologue signal on Watcom thotd |
| Raw `E8` byte scan for calls | Decoded direct calls from descent | Raw `E8` hits (21,953) exceed decoded `call` instructions from the Phase 2 linear sweep (19,481) by about 13%; the sweep count itself includes data decoded as code, so the true decoded-call set is not yet known | Fewer phantom starts; confirm the real ratio with the Zig decoder |

**Deprecated/outdated:**
- Treating `BEGTEXT` as `.text` by name: Watcom section naming; use the executable flag.

## Assumptions Log

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | A stride-4 run of relocated code addresses is a jump table | Measurements, Code Examples | Wrong tables are reported as tables; check each against decoded `jmp [table+idx*4]` sites |
| A2 | D-03 literal reading adds no starts (interpretation) | Pitfall 5 | Tail-only functions missed if the planner implements the literal text |
| A3 | Decoded direct calls give the right call-clue set (no raw scan) | Anti-patterns | Missing starts reached only by raw-scan targets (none measured) |
| A4 | The D-04 thunk rule is correct but untested on a positive case | Measurements | Zero thotd hits give no evidence the rule works; needs a synthetic test |
| A5 | Size = max decoded block end minus start (reference definition) | Output | Output sizes differ from the planner's expectation; decide in Open Question 4 |
| A6 | `jmp [abs]` (FF 25) to an import slot can be detected with `ZydisCalcAbsoluteAddress` and the import directory range | Measurements | Import thunks listed with the wrong reason |
| A7 | Reloc runs of 4 or more are not normally immediates in consecutive instructions | Measurements | Non-table words reported as tables; the measured 162 runs all having length 4 or more is consistent with tables but not proof |

**If this table is empty:** not applicable; the table above must be confirmed by the user before planning locks the clue rules.

## Open Questions

1. **D-03 wording: do `jmp` targets become starts?**
   - What we know: D-03 as written adds nothing new (Pitfall 5). The reference adds `jmp rel32` targets and reports 89% of its missed functions as reached only by `jmp` (`disasm32.py:723-728`, measured on an MSVC binary, not thotd).
   - What's unclear: whether the user intends a direct `jmp` landing in code to start a function when its source is a decoded function body.
   - Recommendation: accept a direct `jmp` target inside code as a start with clue `jmp` when the `jmp` is decoded in a function, and keep the D-03 tail-call marking. This is a change from the literal decision; confirm before planning.
   - **RESOLVED (user default): literal D-03 (Option A).** The `jmp` clue recommendation is not taken in this phase; a direct jmp adds no start. The SC3 effect is measured as `unreached_code_bytes` (plan 05 task 2).

2. **Calling-convention evidence versus success criterion 4.**
   - What we know: SC4 says each function's report confirms the Watcom register convention. The discretion section says record only counts of registers written before each `call`, and defer the summary. ANL-03 is not in this phase.
   - What's unclear: whether SC4 requires a per-function convention verdict in this phase.
   - Recommendation: print per-function register-write counts at call sites (the discretion default) plus a `cc=unknown` field until Phase 4. Confirm the verdict is not required here.
   - **RESOLVED (user default): accepted.** Per-function register-write counts with `cc=unknown` until Phase 4 are accepted; no verdict in Phase 3.

3. **Table reads: cap and miss tolerance.**
   - What we know: D-06 stops at the first non-code entry and D-11 forbids a bounds check. The reference caps at 256 entries (`disasm32.py:242`) and tolerates up to two misses before the first entry (`disasm32.py:260-272`), because some tables start after alignment padding and a strict stop finds nothing.
   - What's unclear: whether the strict D-06 rule is acceptable when it reports `entries=0` for a biased table.
   - Recommendation: keep D-06 strict as locked, add a 256-entry cap as a safety net, and report `entries=0` tables explicitly rather than hiding them. Confirm.
   - **RESOLVED (user default): no cap, as written (D-06).** The 256-entry cap is not added. The strict stop at the first non-code entry is kept, with no miss tolerance; `entries=0` tables are reported explicitly.

4. **Function size definition.**
   - What we know: the output contract is `0x<VA> size=<n>`. The reference defines `end` as the maximum block end and `size = end - start` (`disasm32.py:704-706`).
   - What's unclear: whether tail-called blocks and table arms count toward size.
   - Recommendation: use the reference definition over the function's own decoded blocks. Confirm.

5. **Call clue from decoded calls or from raw `E8` bytes?**
   - What we know: D-01 says "the target of a direct `call`". The reference runs a raw `E8`/`E9` byte scan as a seed pass, then recursive descent (`disasm32.py:710-747`). Raw `E8` hits are 21,953; decoded `call` is 19,481 in the linear sweep.
   - Recommendation: use decoded direct calls from descent only, and report raw-scan-only candidates separately if the user wants them. Confirm.

6. **Import-slot indirect jumps (`jmp [abs]`).**
   - What we know: `FF 25` raw hits are 213. Most are probably import thunks through IAT slots (Phase 6 handles imports). D-10 lists them unresolved.
   - Recommendation: keep them unresolved per D-10, with reason `memory-indirect` plus `import-slot` when the slot lies in the import directory. Confirm that the reason text is the planner's choice.

## Measurements (this session, thotd `game/thotd.exe`)

Provenance: all counts below are from ad hoc Python probes run this session, not from the Zig tool. They are checked against existing Zig test expectations where possible. Re-measure with the Zig implementation.

| Measure | Value | Source | Tag |
|---------|-------|--------|-----|
| Code section | `BEGTEXT`, VA `0x00410000`-`0x00597000`, raw `0x187000` | `pe-recomp inspect` output; `02-05-SUMMARY.md:94` quotes `range=0x00410000-0x00597000` | [VERIFIED: local inspect run] |
| Entry VA | `0x0057abf2` | `inspect` output; `inspect.zig:1134` expects `entry_va=0x0057abf2` | [VERIFIED: local inspect run; src/inspect.zig:1134] |
| HIGHLOW sites, total | 50,632 | `relocs.zig:303` expects `50632`; probe matches | [VERIFIED: src/pe/relocs.zig:303 and local probe] |
| HIGHLOW in BEGTEXT / DGROUP | 28,902 / 21,730 | `relocs.zig:314`, `:317` | [VERIFIED: src/pe/relocs.zig:314,317] |
| HIGHLOW in code: value in code / not | 3,966 / 24,936 | local `reloc_probe.py` | [VERIFIED: local probe] |
| HIGHLOW in data: value in code / not | 1,671 / 20,059 | local `reloc_probe.py` | [VERIFIED: local probe] (D-01 clue sources) |
| Stride-4 runs of code addresses in code | 162 runs, 1,478 entries, longest 236, all of length ≥4 | local `reloc_probe.py` | [VERIFIED: local probe] (D-05 candidates, Assumption A1) |
| Prologue `55 8B EC` | 0 | local `reloc_probe.py`; CONTEXT specifics | [VERIFIED: local probe] |
| Raw `E9` runs of ≥16 in-code slots | 0 | local `probe.py` | [VERIFIED: local probe] (D-04 untested positive case, A4) |
| Raw `FF 24 85` (jmp table form) | 141 | local `probe.py`, byte pattern, not decoded | [VERIFIED: local probe, raw] |
| Raw `FF 14 85` (call table form) | 12 | local `probe.py`, raw | [VERIFIED: local probe, raw] |
| Raw `FF 15` / `FF D0-D7` / `FF 25` / `FF E0-E7` | 608 / 627 / 213 / 6 | local `probe.py`, raw | [VERIFIED: local probe, raw] |
| Raw `E8` / `E9` | 21,953 / 2,433 | local `probe.py`, raw | [VERIFIED: local probe, raw] |
| Decoded `call` count (Phase 2 linear sweep) | 19,481 | `02-05-SUMMARY.md:112` | [VERIFIED: .planning/phases/02-.../02-05-SUMMARY.md:112] |

Raw byte-pattern counts can include mid-instruction matches. The `probe.py` figures are upper bounds for the indirect forms. The planner should set expectations from the Zig decoder output, not from these numbers.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Zig | Build and tests | ✓ | 0.17.1 (`/usr/bin/zig`) | — |
| Zydis (vendored) | Decoder | ✓ | 4.1.1 (`third_party/zydis`) | — |
| thotd game binary | Env-gated tests and baseline counts | ✓ | `/home/galib/recomp-builds/thotd-recomp/game/thotd.exe` | Synthetic fixtures for CI-like runs |
| Python 3 | Ad hoc probes only (not part of tool) | ✓ (no `capstone` module) | — | Not needed by the phase |
| Built `pe-recomp` | Manual checks | ✓ | `zig-out/bin/pe-recomp` present | Rebuild with `zig build` |

**Missing dependencies with no fallback:** none.

**Missing dependencies with fallback:** none.

## Validation Architecture

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Zig built-in `test` blocks (Zig 0.17.1) |
| Config file | `build.zig` (`unit_tests` at line 84, `oracle_tests` at line 151, `test` step at line 153) |
| Quick run command | `zig build test` |
| Full suite command | `PE_RECOMP_GAME=/home/galib/recomp-builds/thotd-recomp/game/thotd.exe zig build test` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| ANL-01 | Clue set from entry, seeds, call, data pointer; each function records its clue | unit (synthetic PE) | `zig build test` | ❌ Wave 0 (`src/analyze/discover.zig`) |
| ANL-01 | Call target outside code is rejected with reason (D-02) | unit | `zig build test` | ❌ Wave 0 |
| ANL-01 | Thunk run of 16 is a table of starts; 15 is not (D-04) | unit | `zig build test` | ❌ Wave 0 |
| ANL-02 | `jmp [table+idx*4]` resolved with entry count (D-09/D-11) | unit (synthetic table) | `zig build test` | ❌ Wave 0 |
| ANL-02 | `call eax`, `call [mem]`, `jmp eax` listed unresolved with reason (D-10) | unit | `zig build test` | ❌ Wave 0 |
| SC2 | Table bytes not decoded as code (D-05) | unit | `zig build test` | ❌ Wave 0 |
| Decoder | Operand export matches Zydis for representative forms | unit | `zig build test` | ❌ Wave 0 (`src/x86/decode.zig`) |
| Relocs | Site iterator count equals `highlow_total` | unit | `zig build test` | ❌ Wave 0 (`src/pe/relocs.zig`) |
| Baseline | thotd function count, table count, unresolved count | env-gated (`PE_RECOMP_GAME`) | `PE_RECOMP_GAME=... zig build test` | ❌ Wave 0 (record once, then pin) |

### Sampling Rate
- **Per task commit:** `zig build test`
- **Per wave merge:** `PE_RECOMP_GAME=... zig build test`
- **Phase gate:** full suite green before `/gsd-verify-work`

### Wave 0 Gaps
- [ ] `src/analyze/discover.zig` and `src/analyze/tables.zig` — clue and table tests
- [ ] `src/analyze.zig` — command handler and output tests (follow `src/inspect.zig` test pattern)
- [ ] `src/x86/decode.zig` — size test update to the new `Insn` size and operand tests
- [ ] `src/pe/relocs.zig` — site iterator test
- [ ] `src/main.zig` — add `_ = @import("analyze.zig");` to the test block (lines 40-51) and replace the `analyze` `.handler = null` at line 26
- [ ] Baseline thotd counts recorded as env-gated expectations (no expected count exists yet)

Test fixtures: `pe32.build` (`pe32.zig:291`) and `pe32.importImage` (`pe32.zig:339`) already build synthetic PE32 images in memory, so no game bytes are committed.

## Security Domain

Required because `security_enforcement` is not set to false.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | no | — |
| V3 Session Management | no | — |
| V4 Access Control | no | Input is read-only (`inspect` and `disasm` already open read-only) |
| V5 Input Validation | yes | Bounds-checked reads through `pe32` helpers; reloc block validation (`relocs.zig:87-92`) |
| V6 Cryptography | no | — |

### Known Threat Patterns for this stack

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Table read past section end | Information disclosure / DoS | Bounds-check every table dword against the section range; 256-entry cap (Open Question 3) |
| Runaway descent or table loop | DoS | Visited set; cap per table; decode-count cap per function |
| Crafted reloc block | Tampering | Reuse `relocs.zig` validation (`BlockInvalid`) |
| VA arithmetic wrap in 32 bits | Tampering | Use `+%` with explicit range checks, as `histogram.zig:190` does |

## Project Constraints (from AGENTS.md)

- Zig for the tool and C for host runtimes (AGENTS.md Constraints). Phase 3 is tool code, so it stays in Zig plus the existing C decoder shim.
- Input is user-supplied and nothing copyrighted is committed. Tests must use synthetic PE images, and thotd-based checks must be env-gated (`PE_RECOMP_GAME`). Measurement scripts stay out of the repo (they were run from `/tmp/p3probe`).
- 32-bit x86 Windows only. Do not add 64-bit paths.
- Linux first. No Windows-specific code in this phase.
- Toolchain not pinned; the build reports the Zig version it used.
- Changes go through a GSD workflow entry point (`/gsd-execute-phase`) rather than direct edits.
- No Capstone in the product binary (Phase 2 check); Capstone is test-only.

## Sources

### Primary (HIGH confidence)
- `src/x86/zydis_shim.h`, `src/x86/zydis_shim.c` — current `pe_insn` layout and `ops[]` handling (read this session)
- `src/x86/decode.zig` — `Insn` mirror, size test at lines 15-18 (read this session)
- `src/pe/relocs.zig` — block walk, HIGHLOW counting, expected counts at lines 303, 314, 317 (read this session)
- `src/pe/pe32.zig` — `isExecutable`, `effectiveSectionSize`, `rvaToOffset`, `sectionForRva`, `build`, `importImage` (read this session)
- `src/config/config.zig` — `entry_points`, `seeds`, `skip_ranges`, `stub_names` (read this session)
- `src/main.zig` — `analyze` reserved at line 26, test block lines 40-51 (read this session)
- `src/inspect.zig`, `src/disasm.zig` — command and output patterns (read this session)
- `third_party/zydis/include/Zydis/DecoderTypes.h` lines 120-259 — operand structs (read this session)
- `third_party/zydis/include/Zydis/Utils.h` lines 60-89 — `ZydisCalcAbsoluteAddress` (read this session)
- `third_party/zydis/include/Zydis/SharedTypes.h` — `ZYDIS_MAX_OPERAND_COUNT` 10 at line 50; operand type constants at lines 212-224 (grep this session)
- `.planning/phases/02-.../02-05-SUMMARY.md` — histogram counts and call count (read this session)
- `.planning/phases/03-.../03-CONTEXT.md`, `REQUIREMENTS.md`, `STATE.md`, `AGENTS.md` (read this session)

### Secondary (MEDIUM confidence)
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/tools/disasm/disasm32.py` — reference algorithm, learning only (no code copied): `thunk_tables` (87-115), `table_entries` (242-272), `_TABLE_JMP` (275-280), `find_branch_targets` (710-747), `find_data_code_pointers` (749+), `find_functions` (910+). Read this session in part.

### Tertiary (LOW confidence)
- None. Items resting on the reference's MSVC results are cited as reference evidence only.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — no new packages; Zydis APIs verified in vendored headers
- Architecture: MEDIUM — pipeline is clear; clue rules D-03 and call source need user decisions
- Pitfalls: HIGH for code facts (verified in source); MEDIUM for table rules (depend on Open Questions 1, 3)
- Measurements: HIGH for the cross-checked totals (50,632 / 28,902 / 21,730); MEDIUM for run and raw-pattern counts (need Zig-side confirmation)

**Research date:** 2026-12-16
**Valid until:** 2026-01-15 (30 days; the repo changes with each phase, so re-check the shim and relocs line numbers before planning)
