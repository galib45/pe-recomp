# Phase 1: Toolkit skeleton and game input - Context

**Gathered:** 2026-12-15
**Status:** Ready for planning

<domain>
## Phase Boundary

Deliver a Zig toolkit skeleton with subcommands. It builds from a clean checkout with one command, takes the game's executable as input, reads a per-game TOML config as data only, and reports what it found. No PE parsing beyond identifying the file, no decoding, no lifting. Those belong to Phases 2 to 4.

</domain>

<decisions>
## Implementation Decisions

### CLI
- **D-01:** The tool is one executable with subcommands. Phase 1 ships the skeleton with `inspect`; `analyze` and `lift` are reserved names and print "not implemented yet" with a non-zero exit. — **Reversibility:** reversible — only the dispatch table changes.
- **D-02:** The main input is the path to the executable file. The folder that contains it is used to locate the game's data files. The tool never copies or modifies game files.

### Per-game config
- **D-03:** The config is TOML, read as data only. Nothing in it is executed or evaluated. — **Reversibility:** costly — every game project writes its config in this format.
- **D-04:** The config holds four lists: entry points, seeds (extra function addresses), skip ranges (data inside code), and stub names (imports to stub by name). It holds no byte patches; those belong to game projects.
- **D-05:** An invalid config is reported with the file path and the key. Unknown keys are errors, not warnings, so typos are caught early.

### Toolchain
- **D-06:** The toolchain is not pinned. The build prints the zig version it used. The project follows zig upgrades in its own code when they happen. BLD-03 and the Phase 1 success criterion are updated to match. — **Reversibility:** reversible.

### Non-system DLLs
- **D-07:** `inspect` lists every imported DLL that is not a Windows system DLL, and marks it as a required module. Lifting those DLLs is not in Phase 1 and is recorded as a v2 requirement.

### Generated output
- **D-08:** Generated output goes to `src/recomp/gen/`. It is gitignored and never committed. This matches the thotd layout, so output can be compared.

### the agent's Discretion
- Exact PE32 validation: machine `0x14c` and optional-header magic `0x10b` on the input file, with a clear error otherwise.
- The exact list of Windows system DLLs for D-07. Start from a small fixed list (kernel32, user32, gdi32, advapi32, winmm, ddraw, dsound, dinput) and extend later.
- Error message wording and exit codes, as long as errors name the file and reason.

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### Project planning
- `.planning/PROJECT.md` — scope, constraints, key decisions
- `.planning/REQUIREMENTS.md` — BLD-03, INPUT-01, INPUT-02 (updated by D-06 and D-07)
- `.planning/ROADMAP.md` — Phase 1 success criteria

### Comparison baseline
- `/home/galib/recomp-builds/thotd-recomp/README.md` — current pipeline, layout and build
- `/home/galib/recomp-builds/thotd-recomp/AGENTS.md` — known gaps; `src/recomp/gen` layout

### Reference (learning only, no code copied)
- `.planning/research/ARCHITECTURE.md` — component boundaries (historical; base-pointer section superseded by RT-01)

</canonical_refs>

<code_context>
## Existing Code Insights

### Reusable Assets
- None. This repository has only `.gitkeep` and `.git`. Phase 1 creates the layout.

### Established Patterns
- thotd-recomp uses zig for the build and keeps generated output out of git. Follow the same.

### Integration Points
- `src/recomp/gen/` is the output root that Phase 4 and Phase 9 write into.

</code_context>

<specifics>
## Specific Ideas

- Config example, for the author to copy:
  ```toml
  [entry]
  points = [0x00401000]

  [seeds]
  functions = [0x00402340]

  [skip]
  ranges = [{ start = 0x00410000, end = 0x00410100 }]

  [stubs]
  names = ["ExitProcess"]
  ```

</specifics>

<deferred>
## Deferred Ideas

- **Lifting non-system DLLs** — noted from D-07; a v2 requirement, not Phase 1.
- **Byte patches (for example no-CD)** — game projects own these, per your earlier decision.
- **Input from ISO, zip or disc images** — game projects own these.

### Reviewed Todos (not folded)
None — no pending todos matched this phase.

None — discussion stayed within phase scope otherwise.

</deferred>

---

*Phase: 01-toolkit-skeleton-and-game-input*
*Context gathered: 2026-12-15*
