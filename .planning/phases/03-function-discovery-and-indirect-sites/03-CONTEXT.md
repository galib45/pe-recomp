# Phase 3: Function discovery and indirect sites - Context

**Gathered:** 2026-12-16
**Status:** Ready for planning

<domain>
## Phase Boundary

Add an `analyze` command that finds the functions in a game's 32-bit x86 code, lists every indirect call or jump site as resolved or unresolved, and reports jump tables and their entry counts. Function discovery uses only the executable and its relocation list. No code map from Ghidra or any other tool is an input. No lifting (Phase 4). Calling-convention evidence and output format are not decided here.

</domain>

<decisions>
## Implementation Decisions

### Function start rules (ANL-01)
- **D-01:** A function start comes from four clues: the entry point, config seeds (`seeds` in the per-game config), the target of a direct `call`, and an address stored as data that a relocation marks. Each function records which clue found it. — **Reversibility:** reversible.
- **D-02:** A call or pointer whose target lands outside `.text` (for example in DGROUP or another data section) is rejected, not treated as a function. It is listed in the output with its address and the reason, so it can be checked.
- **D-03:** A direct `jmp` whose target is a function start counts as a tail call, and the target is treated as its own function start. A `jmp` is not a clue on its own otherwise.
- **D-04:** A run of 16 or more `jmp rel32` slots in a row, each landing in code, is a thunk table. Each slot is a function start. — **Reversibility:** reversible.

### Data inside code
- **D-05:** Jump tables and constants inside `.text` are found from the relocation list (runs of addresses stored as data) and from reading the table behind an indirect `jmp`. Their bytes are excluded from decoding. — **Reversibility:** reversible.
- **D-06:** A table is read from its start until the first entry that is not a code address. Each table is reported as one line with its address and entry count (for example `table at 0x... entries=5`).
- **D-07:** When a byte run could be either code or a table, the tool treats it as data and reports it. Missing a little code is preferred over decoding a table as instructions.
- **D-08:** A location referenced only by a data-style operand (a float or string constant) is excluded from decoding. The config's skip ranges can exclude more.

### Indirect site resolution (ANL-02)
- **D-09:** Only the table form `jmp [table + idx*4]` is resolved. Its targets are the table's entries, read per D-06. — **Reversibility:** reversible.
- **D-10:** Every other indirect call or jump (`call eax`, `call [mem]`, `jmp eax`) is listed as unresolved. Each line gives the address, the instruction and the reason. Nothing is dropped silently.
- **D-11:** The entry count for a resolved table comes from the read-until-non-code rule in D-06, not from a bounds check. Each count is reported with its site.

### the agent's Discretion
These were not discussed. The defaults below are recommendations and can be changed during planning.
- `analyze` output shape: one line per function (`0x<VA> size=<n> clue=<name>`) followed by a total count, with unresolved sites and tables printed after it. A summary file is not needed for this phase.
- Calling-convention evidence (ANL-03 is not in this phase's requirements): only record counts of registers written before each `call` at call sites. Decide the summary format when Phase 4 needs it.
- External code map: not accepted as a required input. Revisit only if discovery misses functions that matter in practice.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Project planning
- `.planning/PROJECT.md`, `.planning/REQUIREMENTS.md` (ANL-01, ANL-02)
- `.planning/ROADMAP.md` — Phase 3 success criteria (criteria 1 to 4)
- `.planning/phases/02-pe-parsing-and-instruction-decoding/02-CONTEXT.md` — decoder choice (D-01), disasm and undecodable rules (D-02, D-03)
- `.planning/phases/02-pe-parsing-and-instruction-decoding/02-05-SUMMARY.md` — histogram sweep results on thotd BEGTEXT

### Reference (learning only, no code copied)
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/tools/disasm/disasm32.py` — recursive descent, E8/E9 target scan (`find_branch_targets`), data-pointer scan (`find_data_code_pointers`), thunk tables (`thunk_tables`), table reads (`table_entries`, `jump_table_targets`)
- `https://github.com/wraitii/recomp-toolkit/blob/main/docs/translator.md` — analysis facts, unresolved-site reporting, discovery report

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `src/x86/decode.zig`: `decodeOne` and `Insn` fields (mnemonic, operands via the Zydis shim), used to find `call`, `jmp` and indirect operands.
- `src/x86/histogram.zig`: linear-sweep pattern over section bytes, with one-byte resync on undecodable input.
- `src/pe/relocs.zig`: relocation parsing, source of the data-pointer clue (D-01) and of table runs (D-05).
- `src/pe/pe32.zig`: section lookup by VA and file bytes (`isExecutable`, `hasFileBytes`).
- `src/config/config.zig`: `seeds`, skip ranges, and stub list (config keys already defined in Phase 1).

### Established Patterns
- Undecodable bytes are reported with address and status, never skipped silently (Phase 2 D-03).
- The Phase 2 sweep counts data bytes as code. Phase 3 is the first place that separates them.

### Integration Points
- `analyze` is a new subcommand in `src/main.zig`. It reuses the PE reader and the Phase 2 decoder.
- The `analyze` name is reserved in Phase 1 with "not implemented yet" (exit 3). Replace that dispatch.

</code_context>

<specifics>
## Specific Ideas

- thotd has zero `push ebp; mov ebp, esp` sequences (Phase 2 measurement), so prologue matching is not a clue.
- Reference: pcrecomp's approach is recursive descent from entry and seeds, then E8/E9 scans, then data pointers. This phase follows the same clue order.

</specifics>

<deferred>
## Deferred Ideas

- **Ghidra or other external code maps** — not an input in this phase (see discretion). Revisit only if discovery misses functions in practice.
- **Runtime-observed indirect targets** (the observe approach in the recomp-toolkit project) — needs the running game and the Linux runtime; belongs in a later phase.
- **Resolving register-based indirect sites** beyond the table form (D-09 excludes them) — later phase if needed.
- **Calling-convention summary output** (ANL-03 is not a Phase 3 requirement) — Phase 4 or later.

### Reviewed Todos (not folded)
None.

None other — discussion stayed within phase scope.

</deferred>

---

*Phase: 03-function-discovery-and-indirect-sites*
*Context gathered: 2026-12-16*
