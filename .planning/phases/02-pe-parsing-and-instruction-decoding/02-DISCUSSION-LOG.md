# Phase 2: PE parsing and instruction decoding - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-12-15
**Phase:** 02-pe-parsing-and-instruction-decoding
**Areas discussed:** Decoder, Packer and DRM detection, Disassembly interface, Instruction histogram, Import and relocation detail

---

## Decoder

| Option | Selected |
|--------|----------|
| Zydis 4.1.1 (product), Capstone test-only | ✓ |
| Own Zig decoder | |
| Capstone as product decoder | |

Comparison requested by user before choosing. Zydis chosen for operand and flag detail the lifter needs.

## Packer and DRM detection

Scope discussed in depth: detection only versus unpacking in game projects. User chose detect, warn and refuse to lift.

| Option | Selected |
|--------|----------|
| Names, entropy and DRM markers | ✓ |
| Names and entropy only | |

Entropy false positive noted: pcrecomp's detector flags thotd's unprotected exe ("entry point inside BEGTEXT"). Decision: keep entropy at a higher threshold; drop the entry-point signal.

## Disassembly interface

| Option | Selected |
|--------|----------|
| Hex VA plus length | ✓ |
| Hex VA only | |
| Function start from seeds (not available before Phase 3) | |

Undecodable bytes: stop with address and bytes (recommended). Confirmed by user's choice of the recommended option.

## Instruction histogram

| Option | Selected |
|--------|----------|
| Group counts plus per-mnemonic detail | ✓ |
| Group counts only | |

## Import and relocation detail

| Option | Selected |
|--------|----------|
| Names and counts | ✓ |
| Full table with IAT slots and relocation sites | |

## the agent's Discretion

- Exit codes for new commands (follow Phase 1 conventions).
- Starting list for the byte-signature table, drawn from pcrecomp's analyze_sections.py, with entries that match ordinary code removed.
- Writable-and-executable sections: warn, and refuse to lift unless the config lists them.
