# Requirements: pe-recomp

**Defined:** 2026-12-15
**Core Value:** Turn a user-supplied 32-bit Windows game folder into a working native Linux build, with the lifter and runtime proven by a per-function oracle and a coverage report. Game projects (such as thotd-recomp) build on this toolkit.

## v1 Requirements

Milestone 1 is the toolkit's Linux path. It is a toolkit, so game-specific distribution formats, patches and playthrough verification belong to the game projects that use it.

### Input

- [x] **INPUT-01**: Toolkit loads an already-extracted 32-bit PE game folder (executable plus data files) as its input
- [x] **INPUT-02**: Toolkit reads a per-game config file (entry points, function seeds, skip list, stub list) that is data-only

### PE Parsing

- [ ] **PE-01**: Toolkit parses PE headers, sections, the import table (including delay imports) and relocations
- [ ] **PE-02**: Toolkit detects packed or DRM-protected executables and stops with a clear message

### Decoding and Analysis

- [ ] **DEC-01**: Toolkit decodes 32-bit x86 instructions, including x87 and SSE, using Zydis
- [ ] **ANL-01**: Toolkit finds functions from entry points, seeds and call targets
- [ ] **ANL-02**: Toolkit resolves jump tables and indirect call/jump sites, or reports each one as unresolved

### Lifting to LLVM IR

- [x] **LIFT-01**: Toolkit lifts integer, flag and control-flow instructions to textual LLVM IR (`.ll`)
- [ ] **LIFT-02**: Toolkit lifts x87 floating-point instructions to LLVM IR
- [ ] **LIFT-03**: Toolkit follows each function's calling convention, described as data (built-ins: cdecl, stdcall, fastcall, thiscall, Watcom register; game projects can add more), and models SEH frames in the lifted code

### Runtime

- [ ] **INT-01**: A game project built on pcrecomp's recomp32 host interface (first: thotd-recomp) builds and runs on pe-recomp's whole-program output in place of its old lifter's output; differences are sorted into generic toolkit changes and game-specific changes (Open: Phase 6 criteria 1 and 2; see 06-DIFFERENCES.md)
- [x] **RT-01**: The lifter rebases each game image at build time: every `.reloc` HIGHLOW (and, for 64-bit later, DIR64) fixup is applied to the image bytes, and the lifted code is emitted for the chosen base (default image base 0x10000000, configurable per game; the whole guest range must be reservable at startup, otherwise the tool stops and names the range). The linked ImageBase is recorded in the build manifest. Fixed mapping at 0x00400000 stays an opt-in mode
- [ ] **RT-02**: Win32 import shims are generated from the import table; an unimplemented import is stubbed and logged by name
- [ ] **RT-03**: `pert` runtime library (core plus `pert-posix`) with a default video backend: the guest's DirectDraw-style framebuffer is shown scaled in a window (SDL3)
- [ ] **RT-04**: `pert` default audio backend: DirectSound-style buffers mix, play, stop and set volume
- [ ] **RT-05**: `pert` default input backend: keyboard and mouse state reach the guest
- [ ] **RT-06**: `pert` backends (video, audio, input, config) are replaceable by a game project through a registration interface; game-specific features (fullscreen toggle, mouse grab, light guns, XDG settings) are built by game projects on this interface, not in pe-recomp

### Build

- [ ] **BLD-01**: Toolkit splits lifted output into many translation units or IR files
- [ ] **BLD-02**: Same input gives byte-identical output (no timestamps, no unordered iteration in the output)
- [x] **BLD-03**: One command builds from a clean checkout; the build reports the zig version it used (no pin; the project follows zig upgrades in its own code)
- [ ] **BLD-04**: Build produces a native Linux executable with optimization on by default (`-O2`)

### Verification

- [ ] **VER-01**: Per-function oracle runs the original code and the lifted function on the same random and edge-case inputs (Unicorn), then compares registers, flags and memory
- [ ] **VER-02**: Each build writes a coverage report: unknown instructions, unresolved imports, unresolved indirect sites, function count

## v2 Requirements

Acknowledged and planned, but not in the current roadmap.

### Targets

- **TGT-01**: Build native Windows executables from the lifted IR
- **TGT-02**: Build native Android executables from the lifted IR (SDL2 path until SDL3 Android is verified)

### Architecture

- **ARCH-01**: 64-bit PE input (lifter and disassembler do not hard-code 32-bit assumptions in v1)
- **ARCH-02**: Replay-capable virtual clock: time functions (`timeGetTime`, `GetTickCount`, `timeSetEvent`) routed through a single seam
- **ARCH-03**: Input-hash cache, so each stage reruns only when its input changes
- **ARCH-04**: Symbol names from linker MAP, PDB, Ghidra or IDA merged into one name source
- **ARCH-05**: Mod/hook override layer so behaviour changes do not require editing generated code
- **ARCH-06**: Lift non-system DLLs that the game executable imports (detected and listed in Phase 1)

## Out of Scope

Explicitly excluded. Documented to prevent scope creep.

| Feature | Reason |
|---------|--------|
| Extracting disc images (`.cue`/`.bin`), ISO and zip inputs | Game-specific distribution formats; owned by game projects |
| Game-specific binary patches (for example no-CD) | Game-specific; owned by game projects |
| Deterministic replay and diff against thotd-recomp | Playthrough verification for thotd; owned by the thotd project |
| Full-playthrough acceptance for thotd | Owned by the thotd project; the toolkit's v1 proves itself with the oracle and coverage report |
| Runtime interpreter or JIT for code the lifter missed | Project excludes emulation; fail loudly and fix the lifter |
| Shipping game bytes, lifted C or LLVM IR in the repo | Legal and distribution constraint |
| Hand-editing generated output | Lost on re-lift; use config or the override layer (v2) |
| Ghidra or IDA as a required dependency | Blocks users and CI; analysis tools stay optional |
| Wine as a runtime | Breaks the address layout and is unreliable for users |
| Direct3D 8/9 shader or Direct3D 10+ translation | Not needed for DirectDraw software-rasterized games; revisit with a second game |
| Multiplayer networking | Not a toolkit concern |
| DRM and packer unpacking (SafeDisc, SecuROM, Steam stub) | Large subsystem; detect and stop instead (PE-02) |
| GUI launcher | CLI pipeline comes first |
| Native re-rendering, texture upscaling, widescreen | Game-specific renderer work, not toolkit scope |
| Copying code from pcrecomp, recomp-kit, xboxrecomp, n64recomp or rexglue | Reference material only |

## Traceability

Which phases cover which requirements. Updated during roadmap creation.

| Requirement | Phase | Status |
|-------------|-------|--------|
| INPUT-01 | Phase 1 | Complete |
| INPUT-02 | Phase 1 | Complete |
| PE-01 | Phase 2 | Pending |
| PE-02 | Phase 2 | Pending |
| DEC-01 | Phase 2 | Pending |
| ANL-01 | Phase 3 | Pending |
| ANL-02 | Phase 3 | Pending |
| LIFT-01 | Phase 4 | Complete |
| LIFT-02 | Phase 5 | Pending |
| LIFT-03 | Phase 9 | Pending |
| RT-01 | Phase 4 | Complete |
| INT-01 | Phase 6 | Pending |
| RT-02 | Phase 8 | Pending |
| RT-03 | Phase 11 | Pending |
| RT-04 | Phase 11 | Pending |
| RT-05 | Phase 11 | Pending |
| RT-06 | Phase 11 | Pending |
| BLD-01 | Phase 10 | Pending |
| BLD-02 | Phase 10 | Pending |
| BLD-03 | Phase 1 | Complete |
| BLD-04 | Phase 10 | Pending |
| VER-01 | Phase 7 | Pending |
| VER-02 | Phase 10 | Pending |

**Coverage:**
- v1 requirements: 23 total
- Mapped to phases: 23
- Unmapped: 0 ✓

---
*Requirements defined: 2026-12-15*
*Last updated: 2026-12-30 (requirement count corrected; checkboxes change only on phase verification)*
