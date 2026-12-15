# Phase 1: Toolkit skeleton and game input - Discussion Log

> **Audit trail only.** Do not use as input to planning, research, or execution agents.
> Decisions are captured in CONTEXT.md — this log preserves the alternatives considered.

**Date:** 2026-12-15
**Phase:** 01-toolkit-skeleton-and-game-input
**Areas discussed:** Config format, CLI shape, Toolchain pin, Input validation (DLLs), Output location

---

## Gray area selection

Selected: Config format, CLI shape, Toolchain pin, Input validation, Output location.

## Input and output (free text)

**User's choice:** The lifter takes the executable file as input. Non-system DLLs the exe imports must also be lifted. No need to pin the toolchain. Generated output goes to `src/recomp/gen`.

## Toolchain pin

| Option | Description | Selected |
|--------|-------------|----------|
| Keep the pin | BLD-03 as written | |
| Drop the pin | Report the zig version used; follow upgrades in code | ✓ |

**User's choice:** Drop the pin — "if zig updates we will also update our code".

## Non-system DLLs

| Option | Description | Selected |
|--------|-------------|----------|
| Detect and list | Phase 1 lists them; lifting later | ✓ |
| Lift in Phase 1 | Adds multi-module lifting to Phase 1 | |

## Config format

Explained the four config lists (entry points, seeds, skip ranges, stub names) and why a static lifter needs them.

| Option | Description | Selected |
|--------|-------------|----------|
| TOML | Comments allowed; readable seed lists | ✓ |
| JSON | Strict, no comments | |

## CLI shape

| Option | Description | Selected |
|--------|-------------|----------|
| Subcommands | inspect, analyze, lift | ✓ |
| Separate executables | One executable per step | |

## Deferred Ideas

- Lifting non-system DLLs (v2, ARCH-06)
- Byte patches such as no-CD (game projects)
- ISO, zip and disc image input (game projects)

## the agent's Discretion

- PE32 validation rules
- Windows system DLL list (start small, extend later)
- Error message wording and exit codes
