# Phase 3: Function discovery and indirect sites - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-12-16
**Phase:** 03-function-discovery-and-indirect-sites
**Areas discussed:** Function start rules, Data inside code, Indirect site resolution

---

## Function start rules

| Option | Description | Selected |
|--------|-------------|----------|
| All four (Recommended) | Entry, seeds, call/jmp targets, data pointers | ✓ |
| Entry, seeds, calls only | No data pointers | |
| Entry and seeds only | Config only | |

**User's choice:** All four clue sources.

| Option | Description | Selected |
|--------|-------------|----------|
| Reject and report (Recommended) | Outside .text: not a start, reported | ✓ |
| Accept if it decodes | Treat as code if valid | |

**User's choice:** Reject and report.

| Option | Description | Selected |
|--------|-------------|----------|
| Target is a start (Recommended) | jmp to a function start = tail call | ✓ |
| Ignore for starts | Only calls count | |

**User's choice:** Target is a start.

| Option | Description | Selected |
|--------|-------------|----------|
| Each slot is a start (Recommended) | 16+ jmp rel32 run = thunk table | ✓ |
| Treat as data | Report as table instead | |

**User's choice:** Each slot is a start.

---

## Data inside code

| Option | Description | Selected |
|--------|-------------|----------|
| Relocation runs + table read (Recommended) | Relocation runs and jmp table read | ✓ |
| Config skip ranges only | No guessing | |
| Both | Relocation runs suggest, config confirms | |

**User's choice:** Relocation runs + table read.

| Option | Description | Selected |
|--------|-------------|----------|
| Address + entry count (Recommended) | One line per table | ✓ |
| Address only | | |

**User's choice:** Address + entry count.

| Option | Description | Selected |
|--------|-------------|----------|
| Treat as data (Recommended) | Unsure = data, reported | ✓ |
| Treat as code | | |

**User's choice:** Treat as data.

| Option | Description | Selected |
|--------|-------------|----------|
| Skip if referenced as data (Recommended) | Float/string constants excluded | ✓ |
| Leave to config | | |

**User's choice:** Skip if referenced as data.

**User's note:** "proceed according to your recommendation. will review later if any issue occurs"

---

## Indirect site resolution

| Option | Description | Selected |
|--------|-------------|----------|
| Table form only (Recommended) | jmp [table+idx*4] only | ✓ |
| Table form + simple register | Also constant-loaded registers | |

**User's choice:** Table form only.

| Option | Description | Selected |
|--------|-------------|----------|
| Read until non-code (Recommended) | pcrecomp-style entry read | ✓ |
| Use a bounds check | cmp-based limit | |

**User's choice:** Read until non-code.

| Option | Description | Selected |
|--------|-------------|----------|
| Address + reason (Recommended) | Reason per unresolved site | ✓ |
| Address only | | |

**User's choice:** Address + reason.

---

## the agent's Discretion

- `analyze` output shape: not discussed; default is one line per function plus total count.
- Calling-convention evidence: not discussed; default is counts of registers written before calls, format deferred.
- External code map: not discussed; default is not accepted as a required input.

## Deferred Ideas

- Ghidra or external code maps (revisit only if discovery misses functions in practice).
- Runtime-observed indirect targets (needs running game and Linux runtime).
- Register-based indirect site resolution beyond the table form.
- Calling-convention summary output (ANL-03 not in this phase).
