# pe-recomp

## What This Is

A reusable static-recompilation toolkit. It lifts 32-bit x86 Windows (PE) programs to LLVM IR and builds them into native applications. Individual game projects (such as `thotd-recomp`) use it as a library-like toolkit, and supply their own distribution handling, game-specific patches and verification. It is written in Zig, with the host runtimes in C.

Target platforms: Linux first (milestone 1), then Windows and Android. 64-bit PE comes later.

## Core Value

Lift a user-supplied 32-bit Windows executable to LLVM IR and build a working native Linux binary, with the lifter proven correct per function and each build's gaps reported. If the lifter is not correct, nothing built on it works.

## Requirements

### Validated

(None yet — ship to validate)

### Active

- [ ] Load an already-extracted 32-bit PE game folder and parse it (headers, sections, imports, relocations)
- [ ] Decode x86-32 (including x87 and SSE) and lift to textual LLVM IR
- [ ] Generate Win32 import shims from the import table; log and stub anything unimplemented
- [ ] `pert` runtime library in C (core plus `pert-posix` for Linux and later Android): Win32 runtime with default, replaceable video, audio, input and config backends; game-specific host features stay in game projects
- [ ] Per-function oracle (Unicorn) verifies lifted code against the original
- [ ] Per-build coverage report (unknown instructions, unresolved imports and indirect sites, function count)
- [ ] Split, deterministic output from a pinned toolchain, built with one command
- [ ] Windows native target (milestone 2)
- [ ] Android native target (milestone 2)

### Out of Scope

- Extracting disc images (`.cue`/`.bin`), ISO and zip inputs — game-specific distribution formats, owned by the game projects
- Game-specific binary patches (for example no-CD) — owned by the game projects
- Deterministic replay and diff against thotd-recomp — owned by the thotd project
- Shipping any game files or assets in the repository — the user always supplies their own copy — legal and distribution reasons
- 64-bit Windows programs — deferred to a later milestone
- Copying code from pcrecomp, the recomp-kit fork, xboxrecomp, n64recomp or rexglue — they are references for learning only
- Emulation (interpreting x86 at runtime) — the goal is ahead-of-time recompilation

## Context

- **Existing work:** `/home/galib/recomp-builds/thotd-recomp` is a working static recompilation of The House of the Dead. It uses a Python lifter that writes C, plus a C host runtime (SDL2 on Linux and Android, the Windows API on Windows), built with zig. It is in early alpha. Its README and `AGENTS.md` describe the current pipeline. It is the comparison baseline and the first game project to consume this toolkit.
- **Current state (2026-12-30):** thotd-recomp builds on Linux using pe-recomp's lift for 4010 of 4171 functions and reaches its title screen; 22 bodies still come from the old lifter and there are 146 trap stubs. Its Win32 host is still pcrecomp's. Gameplay with the current build is unverified.
- **References:** pcrecomp (sp00nznet), the recomp-kit fork, xboxrecomp, n64recomp and rexglue. All are for studying design only.
- **Distribution formats differ per title:** The House of the Dead ships as a `.cue`/`.bin` disc image; others may ship as ISO, zip or an extracted folder. Each game project handles its own format.
- **Known gap:** the existing thotd-recomp has not yet been played start to finish. Its Windows, Android and some host features are only partly verified.

## Constraints

- **Language**: Zig for the tool, C for host runtimes — chosen by the user
- **Input**: user-supplied, already-extracted game files; nothing copyrighted is committed — legal and distribution reasons
- **Scope**: 32-bit x86 Windows only for now — 64-bit deferred
- **Platforms**: Linux first; Windows and Android are later milestones — sequencing
- **Toolchain**: not pinned; the build reports the zig version it used, and the project follows zig upgrades in its own code

## Key Decisions

| Decision | Rationale | Outcome |
|----------|-----------|---------|
| Output via textual LLVM IR, compiled with `zig cc` | Lets one lifted program target Linux, Windows and Android through LLVM backends; no LLVM C API link | — Pending |
| Zig for the tool, C for runtimes | Chosen by the user; C runtimes match the reference projects | — Pending |
| Guest image rebased at build time from the `.reloc` table; fixed 0x00400000 mapping is opt-in | Correctness then depends only on the relocation table, not on decoding each operand; avoids runtime delta (`GVA`) at every address use; verified by a shifted-base test (2026-12-15 experiment on thotd: 50,632 of 50,632 fixups consistent). Default image base 0x10000000: free on this Linux host for a 16 MB span at every candidate tested, clear of the Wine range 0x00332000–0x00430000, and below the 0x70000000 region used by Android's ART boot image. Windows and Android still need a reservation check | — Pending |
| x87 lifted as 64-bit doubles with documented drift (2026-12-18) | Shares one stack with the host header and the fallback C; faster route than 80-bit | — Pending |
| Toolkit, not a single game | Game projects (such as thotd-recomp) own distribution formats, patches and playthrough verification | — Pending |
| Milestone 1 verified by per-function oracle and coverage report | Verifies the lifter directly, without needing a full game run | — Pending |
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
*Last updated: 2026-12-30 after the first whole-game build*
