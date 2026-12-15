# pe-recomp

## What This Is

A reusable static-recompilation toolchain. It lifts 32-bit x86 Windows (PE) programs to LLVM IR, then builds them into native applications for Linux, Windows and Android. The game's own code runs natively, with its Win32 and DirectX calls routed to a host runtime. It is written in Zig, with the host runtimes in C.

The first target program is *The House of the Dead* (SEGA, 1998, Win32), built by the existing `thotd-recomp` project. This project's output will be compared against that project's output.

## Core Value

Turn a user-supplied 32-bit Windows game into a working native build on Linux, reliably and reproducibly. If the thotd-recomp full playthrough does not work end-to-end, nothing else matters.

## Requirements

### Validated

(None yet — ship to validate)

### Active

- [ ] Lift 32-bit x86 PE code to LLVM IR using Zig tooling
- [ ] Build native Linux executables from the lifted IR
- [ ] C host runtime that maps Win32 and DirectX calls to the host platform (Linux first)
- [ ] thotd-recomp is fully playable end-to-end on Linux (first milestone)
- [ ] Accept the user's own game copy in any of: disc image (`.cue`/`.bin`), ISO, zip, or extracted folder
- [ ] Compare output against the existing thotd-recomp build to verify correctness
- [ ] Build native Windows executables from the lifted IR
- [ ] Build native Android executables from the lifted IR

### Out of Scope

- Shipping any game files or assets in the repository — the user always supplies their own copy — legal and distribution reasons
- 64-bit Windows programs — deferred to a later milestone
- Copying code from pcrecomp, the recomp-kit fork, xboxrecomp, n64recomp or rexglue — they are references for learning only
- Emulation (interpreting x86 at runtime) — the goal is ahead-of-time recompilation

## Context

- **Existing work:** `/home/galib/recomp-builds/thotd-recomp` is a working static recompilation of The House of the Dead. It uses a Python lifter that writes C, plus a C host runtime (SDL2 on Linux and Android, the Windows API on Windows), built with zig. It is in early alpha. Its README and `AGENTS.md` describe the current pipeline.
- **References:** pcrecomp (sp00nznet), the recomp-kit fork, xboxrecomp, n64recomp and rexglue. All are for studying design only.
- **Target game (first):** The House of the Dead. Distribution formats differ per title: this one ships as a `.cue`/`.bin` disc image, but others may ship as ISO, zip, or an extracted folder.
- **Known gap:** the existing project has not yet been played start to finish. Its Windows, Android and some host features are only partly verified.

## Constraints

- **Language**: Zig for the tool, C for host runtimes — chosen by the user
- **Input**: user-supplied game files only; nothing copyrighted is committed — legal and distribution reasons
- **Scope**: 32-bit x86 Windows only for now — 64-bit deferred
- **Platforms**: Linux first; Windows and Android are later targets — milestone sequencing

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Output via LLVM IR | Lets one lifted program target Linux, Windows and Android through LLVM backends | — Pending |
| Zig for the tool, C for runtimes | Chosen by the user; C runtimes match the reference projects | — Pending |
| First milestone: thotd-recomp full playthrough on Linux | A concrete end-to-end test; the existing project gives a comparison baseline | — Pending |
| Reference projects for learning only, no code copied | Keeps the project's own design and licensing clean | — Pending |
| User supplies their own game files | No copyrighted content in the repo | — Pending |

## Evolution

This document evolves at phase transitions and milestone boundaries.

**After each phase transition** (via `/gsd-transition`):
1. Requirements invalidated? → Move to Out of Scope with reason
2. Requirements validated? → Move to Validated with phase reference
3. New requirements emerged? → Add to Active
4. Decisions to log? → Add to Key Decisions
5. "What This Is" still accurate? → Update if drifted

**After each milestone** (via `/gsd-complete-milestone`):
1. Full review of all sections
2. Core Value check — still the right priority?
3. Audit Out of Scope — reasons still valid?
4. Update Context with current state

---
*Last updated: 2026-12-15 after initialization*
