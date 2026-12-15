# Phase 2: PE parsing and instruction decoding - Context

**Gathered:** 2026-12-15
**Status:** Ready for planning

<domain>
## Phase Boundary

Extend `inspect` with the full PE picture (headers, sections, imports, relocations, protection check) and add a manual disassembly command that decodes 32-bit x86 at a given address. No function discovery (Phase 3) and no lifting (Phase 4). Phase 1's `inspect` output stays; this phase adds to it.

</domain>

<decisions>
## Implementation Decisions

### Decoder
- **D-01:** Instruction decoding uses Zydis 4.1.1 with Zycore 1.5.2 (the version Zydis 4.1.1 pins), vendored as C source and built with `zig cc`. Capstone 5.0.9 is a test-only oracle: it is never linked into the tool. The first plan task is a Zydis spike that decodes one real function of thotd in 32-bit mode. — **Reversibility:** costly — the lifter's operand model is built on Zydis.

### Disassembly command
- **D-02:** `disasm <hexVA> --len <bytes>` decodes exactly that many bytes starting at the address and prints each instruction with its address, raw bytes and text. `<hexVA>` is the absolute virtual address (ImageBase plus RVA), so `0x00410000` is the start of thotd's code section. `inspect` prints both the RVA and the VA of each section. The address and length are supplied by the user. — **Reversibility:** reversible.
- **D-03:** If the decoder hits bytes it cannot decode, the command prints the address and raw bytes as an error and exits non-zero. Nothing is skipped silently. Discovery of function boundaries is not part of this phase.

### Packer and DRM detection
- **D-04:** Detection uses three signals: known packer and DRM section names, a byte-signature list for known packers and DRM products, and per-section entropy. The entropy threshold is set high and checked against thotd's code section, which currently scores 6.5, so ordinary code does not trigger it. The entry-point location is **not** used as a signal, because Watcom places the entry point in its code section (`BEGTEXT`).
- **D-05:** When a protection is detected, the tool prints a warning that names it and refuses to lift. `inspect` still lists the sections, and `disasm` refuses to decode a flagged file. — **Reversibility:** reversible.

### Instruction histogram
- **D-06:** `inspect --histogram` prints counts per instruction group (x87, SSE, SSE2, integer, control flow, other) and the top mnemonics inside each group.

### Import and relocation detail
- **D-07:** `inspect` prints import names grouped by DLL, the total relocation count, and relocation counts per section. It does not print IAT slot addresses or individual relocation sites. Delay-load DLL names are already listed from Phase 1.

### the agent's Discretion
- Exit codes for the new commands, provided they follow Phase 1's convention (1 for rejected input, 2 for usage, 3 for not implemented).
- The byte-signature list: start from pcrecomp's `analyze_sections.py` list, drop any entry that matches common code, and record which entries were dropped and why.
- Self-modifying code: a section that is both writable and executable produces a warning. Lifting such a file is refused unless the config lists the section. The config key is added here, and no other changes to the config format.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Project planning
- `.planning/PROJECT.md`, `.planning/REQUIREMENTS.md` (PE-01, PE-02, DEC-01)
- `.planning/ROADMAP.md` — Phase 2 success criteria (criterion 4 requires a Capstone comparison)
- `.planning/phases/01-toolkit-skeleton-and-game-input/01-CONTEXT.md` and the Phase 1 SUMMARY files

### Reference (learning only, no code copied)
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/tools/pe/analyze_sections.py` — protection signature list and entropy routine
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/tools/disasm/decode16.py` — address and length command shape
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/tools/disasm/disasm32.py` — `NOT_COMPILED` data check and the stop-at-undecodable behaviour

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- `src/pe/pe32.zig`: identification, rejection reasons, and the `Diag` out-parameter pattern.
- `src/pe/imports.zig`: import and delay DLL walks with the system-DLL list.
- `src/inspect.zig`: section listing with the Watcom size rule, and config loading.
- `src/config/`: TOML subset parser (the config key for D-04's writable-executable exception goes here).

### Established Patterns
- Rejection lines: `inspect: <path>: rejected: <reason>`, exit 1.
- Reserved commands print `<name>: not implemented yet` and exit 3.

### Integration Points
- `disasm` is a new subcommand in `src/main.zig`, reusing the PE reader for section lookup.

</code_context>

<specifics>
## Specific Ideas

- Example invocation: `pe-recomp disasm 0x00410000 --len 64 game.exe`.

</specifics>

<deferred>
## Deferred Ideas

- **Function discovery** (start and end addresses without user input) — Phase 3. Starts come from entry points, exports, config seeds, CALL targets and data pointers. Prologue matching is not used: thotd has zero `push ebp; mov ebp, esp` sequences.
- **Unpacking packed or DRM-protected files** — not in this toolkit; game projects own it, per the Phase 2 scope discussion.
- **Ghidra or IDA code maps** — optional, as established; not a dependency.

None — discussion stayed within phase scope otherwise.

</deferred>

---

*Phase: 02-pe-parsing-and-instruction-decoding*
*Context gathered: 2026-12-15*
