# Phase 1: Toolkit skeleton and game input - Research

**Researched:** 2026-12-15
**Domain:** Zig 0.17.1 CLI skeleton, build.zig, PE32 identification, strict data-only TOML config
**Confidence:** HIGH for the Zig 0.17.1 API and PE header facts (probed locally); MEDIUM for the TOML subset design (no std parser exists, so it is hand-written)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions
- **D-01:** The tool is one executable with subcommands. Phase 1 ships the skeleton with `inspect`; `analyze` and `lift` are reserved names and print "not implemented yet" with a non-zero exit. — **Reversibility:** reversible — only the dispatch table changes.
- **D-02:** The main input is the path to the executable file. The folder that contains it is used to locate the game's data files. The tool never copies or modifies game files.
- **D-03:** The config is TOML, read as data only. Nothing in it is executed or evaluated. — **Reversibility:** costly — every game project writes its config in this format.
- **D-04:** The config holds four lists: entry points, seeds (extra function addresses), skip ranges (data inside code), and stub names (imports to stub by name). It holds no byte patches; those belong to game projects.
- **D-05:** An invalid config is reported with the file path and the key. Unknown keys are errors, not warnings, so typos are caught early.
- **D-06:** The toolchain is not pinned. The build prints the zig version it used. The project follows zig upgrades in its own code when they happen. BLD-03 and the Phase 1 success criterion are updated to match. — **Reversibility:** reversible.
- **D-07:** `inspect` lists every imported DLL that is not a Windows system DLL, and marks it as a required module. Lifting those DLLs is not in Phase 1 and is recorded as a v2 requirement.
- **D-08:** Generated output goes to `src/recomp/gen/`. It is gitignored and never committed. This matches the thotd layout, so output can be compared.

### the agent's Discretion
- Exact PE32 validation: machine `0x14c` and optional-header magic `0x10b` on the input file, with a clear error otherwise.
- The exact list of Windows system DLLs for D-07. Start from a small fixed list (kernel32, user32, gdi32, advapi32, winmm, ddraw, dsound, dinput) and extend later.
- Error message wording and exit codes, as long as errors name the file and reason.

### Deferred Ideas (OUT OF SCOPE)
- **Lifting non-system DLLs** — noted from D-07; a v2 requirement (ARCH-06), not Phase 1.
- **Byte patches (for example no-CD)** — game projects own these.
- **Input from ISO, zip or disc images** — game projects own these.
</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| BLD-03 | One command builds from a clean checkout; the build reports the zig version it used (no pin) | `build.zig` on Zig 0.17.1 API (probed); `builtin.zig_version_string` prints `0.17.1` (probed) |
| INPUT-01 | Toolkit loads an already-extracted 32-bit PE game folder (executable plus data files) as its input | PE32 identification via `std.coff` constants (read this session); folder listing via `std.Io.Dir` (probed) |
| INPUT-02 | Toolkit reads a per-game config file (entry points, seeds, skip list, stub list) that is data-only | No TOML in Zig std (grep-verified); hand-written strict subset parser recommended (see Don't Hand-Roll) |
</phase_requirements>

## Summary

Phase 1 is a skeleton: one Zig executable with a subcommand dispatch table (`inspect` implemented; `analyze` and `lift` reserved), a `build.zig` that builds it from a clean checkout and prints the zig version, a PE32 identifier for the input executable, and a strict data-only TOML reader for the per-game config. There are no third-party packages in this phase, so the package legitimacy gate has nothing to audit.

Three facts shape the plan. First, Zig 0.17.1's standard library has **no TOML parser** (case-insensitive grep of `/usr/lib/zig/std` for "toml" returns nothing) and its `zon` parser is for Zig Object Notation, not TOML. The config reader therefore has to be written by hand, and it must stay a strict subset (the four D-04 lists, integers, and inline tables). Second, the project's own `AGENTS.md` still says the toolchain is "zig 0.17.1 ... pinned", which conflicts with locked decision D-06. Third, D-07 needs the import table read, but the phase boundary says "No PE parsing beyond identifying the file". The planner must settle both (see Open Questions).

The thotd project shows the two traps this tool must handle from the start: the Watcom linker leaves `VirtualSize` at 0 on every section, so section size must fall back to `SizeOfRawData`, and a `.gitignore` entry is needed for generated C. The repo has **no `.gitignore` yet** (verified: `git check-ignore` reports `src/recomp/gen` is not ignored).

**Primary recommendation:** One `build.zig` producing `zig-out/bin/pe-recomp` from `src/main.zig`, with `inspect` as the only implemented subcommand. Put PE identification and the minimal import walk in `src/pe/`, the TOML subset parser in `src/config/`, and write a `.gitignore` covering `zig-out/`, `.zig-cache/`, `src/recomp/gen/` and `game/`. Test with `zig build test` using PE fixtures synthesized in code, never game bytes.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| Subcommand dispatch and exit codes | CLI (`src/main.zig`) | — | Single entry point; D-01 needs one dispatch table |
| Build and version report | Build system (`build.zig`) | — | BLD-03; `zig build` owns the output and the version line |
| PE32 identification and folder listing | Input module (`src/pe/`, `src/inspect.zig`) | — | INPUT-01; reads only, never writes game files (D-02) |
| Non-system DLL listing (D-07) | Input module (`src/pe/`) | — | Needs the import directory; shares the section-to-offset mapping with PE parsing |
| Config read and key validation | Config module (`src/config/`) | — | INPUT-02; data only, strict keys (D-03, D-05) |
| Generated output root (`src/recomp/gen/`) | Build/output (gitignore) | Phase 4/9 writers | D-08; Phase 1 creates the path and ignore rule only |

## Standard Stack

### Core
| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| Zig std | 0.17.1 (local `/usr/bin/zig`, `builtin.zig_version_string` = `0.17.1`) | CLI, file I/O, build system, `std.coff` constants | Only toolchain in use; no packages needed |
| `std.coff` | bundled with 0.17.1 | PE constants (`Header`, `OptionalHeader.Magic`, `SectionHeader`, machine enum) | Maintained with the compiler; avoids hand-typed magic numbers |

### Supporting
| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| `std.testing` / `zig test` | bundled | Unit tests for the PE reader and config parser | `zig build test` (probed: `zig test` runs and passes) |

### Alternatives Considered
| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Hand-written TOML subset | A third-party Zig TOML package | None verified for Zig 0.17.1 in this session; adding a package needs a legitimacy check and a pinned hash. Not recommended for four lists. |
| Hand-written TOML subset | Config as ZON | D-03 requires TOML; ZON is not TOML, and game projects would have to write a different format. |
| Hand-written TOML subset | JSON | D-03 requires TOML. |

**Installation:** none. No external packages in Phase 1.

**Version verification:** `zig version` → `0.17.1` (local shell). `zig build-exe` on a probe program compiled and ran, printing `zig_version=0.17.1`. No npm/pip/cargo packages are involved.

## Package Legitimacy Audit

No external packages are installed in this phase. The Zig standard library ships with the toolchain. Nothing to audit.

**Packages removed due to [SLOP] verdict:** none
**Packages flagged as suspicious [SUS]:** none

## Architecture Patterns

### Recommended Project Structure
```
build.zig            # one executable, `zig build`, `zig build test`
build.zig.zon        # package manifest (only if the 0.17 build needs one; verify when scaffolding)
.gitignore           # zig-out/, .zig-cache/, src/recomp/gen/, game/
src/
├── main.zig         # argv parsing, subcommand dispatch table, exit codes
├── inspect.zig      # `inspect <exe>`: validate PE32, list folder, list DLLs, read config
├── pe/
│   ├── pe32.zig     # DOS/NT header, optional header magic, section table, RVA->offset
│   └── imports.zig  # import directory walk (DLL names only in Phase 1)
├── config/
│   └── toml.zig     # strict subset parser, path+key errors
└── recomp/gen/      # gitignored; created empty by Phase 1 build step, filled in Phases 4/9
```

### Pattern 1: Subcommand dispatch with reserved names
**What:** A table of `{name, handler, status}`. `inspect` has a handler; `analyze` and `lift` have a handler that prints `not implemented yet` to stderr and returns non-zero.
**When to use:** D-01.
**Example:** See Code Examples (probed `main` signature).

### Pattern 2: Section size with the Watcom fallback
**What:** The size of a section in memory is `VirtualSize` if non-zero, else `SizeOfRawData`. Use this for RVA-to-file-offset mapping, the import walk, and any range checks.
**When to use:** Every PE read in this phase, because the game is Watcom-built.
**Source:** thotd's own loader rule, read this session:
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/native32/native32.c:349-351` reads `static uint32_t sec_size(const IMAGE_SECTION_HEADER* s) { return s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData; }`
- `/home/galib/recomp-builds/thotd-recomp/src/linux/watcom_sections.c:4-8` documents that the Watcom linker "leaves VirtualSize 0 on every section".

### Pattern 3: Strict config with path and key in every error
**What:** The parser returns a tagged error with `{file, key, reason}`. Unknown top-level tables and unknown keys within a table are errors (D-05).
**When to use:** INPUT-02.

### Anti-Patterns to Avoid
- **Writing into the game folder:** D-02 forbids it. Read with `Dir.cwd().readFileAlloc`, never write there.
- **Trusting `e_lfanew`, section counts, or RVAs without bounds checks:** the input is untrusted. See Security Domain.
- **Treating unknown TOML keys as warnings:** D-05 makes them errors.
- **Adding a `target triple` or hard-coding `x86-windows` in the tool build:** the tool is a host executable; the 32-bit target applies to the game, not the tool (Phase 4+).

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| PE machine and magic constants | Typed-in `0x14c`, `0x10b` | `std.coff` enums (`IMAGE.FILE.MACHINE.I386`, `OptionalHeader.Magic.PE32`) | Verified in the std source; avoids typos |
| Full TOML 1.0 | A general TOML parser | A strict subset: tables, `key = integer|integer-array|inline-table-array|string`, comments | D-04 needs four lists only; a subset is smaller to audit and rejects everything else |
| Reading the file | Manual `fopen` analogue | `std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited)` | Probed working |

**Key insight:** The TOML subset is the one piece that must be hand-written, because no std parser exists. Keep its grammar small and reject anything outside it, so the parser is safe on untrusted-looking input.

## Common Pitfalls

### Pitfall 1: Watcom `VirtualSize == 0`
**What goes wrong:** Sizing sections by `VirtualSize` alone makes Watcom sections look empty, so an import or RVA check reports no data.
**Why it happens:** Watcom's linker writes `SizeOfRawData` and leaves `VirtualSize` 0 (thotd `watcom_sections.c:4-8`).
**How to avoid:** Use the `sec_size` rule from Pattern 2.
**Warning signs:** `inspect` reports zero-size sections or "RVA not in any section" for valid imports.

### Pitfall 2: D-07 needs a PE import walk, but the phase says no PE parsing
**What goes wrong:** The planner reads "No PE parsing beyond identifying the file" and omits the import walk, then D-07 cannot be met.
**Why it happens:** CONTEXT.md's domain section and D-07 disagree.
**How to avoid:** Plan a minimal import-directory walk that returns DLL names only (no thunks, no delay imports). Flag it in the plan. Full import parsing (PE-01, delay imports) stays in Phase 2.
**Warning signs:** The `inspect` task has no task that reads data directory index 1.

### Pitfall 3: Stale "pinned zig" wording in AGENTS.md
**What goes wrong:** `AGENTS.md` line 19 still reads "Toolchain: zig 0.17.1 with its bundled LLVM, pinned — reproducible builds". A reviewer or the planner may treat that as a requirement and add a pin, contradicting D-06.
**How to avoid:** Treat D-06 as the newer locked decision and update the AGENTS.md constraint in this phase (see Open Questions).

### Pitfall 4: No `.gitignore` exists yet
**What goes wrong:** The first `zig build` creates `.zig-cache/` and `zig-out/`, and the first lift writes `src/recomp/gen/`, which then shows as untracked.
**How to avoid:** Create `.gitignore` in the first plan, before the first build. Verified: `git status` is clean now and `git check-ignore` finds no rule.
**Warning signs:** `git status --short` lists `zig-out/` after the first build.

### Pitfall 5: `inspect` on a folder with no executable
**What goes wrong:** The tool crashes on a missing executable or an empty folder, instead of the clear message success criterion 2 asks for.
**How to avoid:** Check for a regular file, then the `MZ` DOS signature, then `e_lfanew` and the `PE\0\0` signature, then the machine and magic, each with its own error message naming the file.

### Pitfall 6: TOML integers written as hex
**What goes wrong:** The example config uses `0x00401000`. A parser that accepts only decimal fails the author's own example.
**How to avoid:** Accept `0x` hex with optional underscores in integers (see Assumptions Log A3), and test the D-04 example verbatim.

## Code Examples

### Probed: Zig 0.17.1 `main`, stdout writer, file read, version string
Compiled and run locally on Zig 0.17.1 (`zig build-exe probe.zig` → `zig_version=0.17.1`, `read 689 bytes`):

```zig
const std = @import("std");
const builtin = @import("builtin");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    var buf: [256]u8 = undefined;
    var w = std.Io.File.stdout().writer(io, &buf);
    try w.interface.print("zig_version={s}\n", .{builtin.zig_version_string});
    try w.interface.flush();
    const data = std.Io.Dir.cwd().readFileAlloc(io, "probe.zig", gpa, .unlimited) catch |e| {
        try w.interface.print("read error: {s}\n", .{@errorName(e)});
        try w.interface.flush();
        return;
    };
    defer gpa.free(data);
    try w.interface.print("read {d} bytes\n", .{data.len});
    try w.interface.flush();
}
```

Tagged: `[VERIFIED: local probe, zig 0.17.1]`. Note the `io` argument on every `std.Io` call; old `std.io` and `std.fs` examples will not compile.

### Probed: `zig test` runs
`zig test t.zig` with a `test` block using `std.testing.expect` printed `All 1 tests passed.` `[VERIFIED: local probe]`

### Verified std constants (quoted from source)
`/usr/lib/zig/std/coff.zig:198-201`:
```
    pub const Magic = enum(u16) {
        PE32 = 0x10b,
        @"PE32+" = 0x20b,
        _,
```
`/usr/lib/zig/std/coff.zig:1476-1477`:
```
            /// Intel 386 or later processors and compatible processors
            I386 = 0x14c,
```
`[VERIFIED: /usr/lib/zig/std/coff.zig:198-201, 1476-1477]`. Also `SectionHeader` fields (`virtual_size`, `virtual_address`, `size_of_raw_data`, `pointer_to_raw_data`) at `coff.zig` (struct read at lines 1-130 region; field names confirmed).

### Build skeleton (0.17 API)
The `createModule` / `addExecutable(.{ .name, .root_module })` shape is the one thotd uses. Quoted from `/home/galib/recomp-builds/thotd-recomp/build.zig:70-75`:
```
    const recomp = b.addExecutable(.{
        .name = "thotd_recomp",
        // No UBSan ...
        .root_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true, .sanitize_c = .off, .strip = strip }),
    });
```
`[VERIFIED: thotd build.zig:70-75]`. For this tool, the module needs `root_source_file`, which thotd does not show. `[ASSUMED]` until the planner's first `zig build` confirms it.

```zig
// build.zig sketch (ASSUMED API details; confirm on first build)
const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    std.debug.print("zig {s}\n", .{builtin.zig_version_string}); // the version report (BLD-03)
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const exe = b.addExecutable(.{
        .name = "pe-recomp",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"), // ASSUMED field name
            .target = target,
            .optimize = optimize,
        }),
    });
    b.installArtifact(exe);
    const run = b.addRunArtifact(exe);
    if (b.args) |args| run.addArgs(args);
    b.step("run", "run pe-recomp").dependOn(&run.step);
    const tests = b.addTest(.{ .root_module = exe.root_module });
    b.step("test", "run unit tests").dependOn(&b.addRunArtifact(tests).step);
}
```

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| zig | build and tests (BLD-03) | ✓ | 0.17.1 (`/usr/bin/zig`) | — |
| git | clean-checkout and ignore checks | ✓ | present (repo exists) | — |
| thotd-recomp checkout | comparison baseline only (not a build input) | ✓ | `/home/galib/recomp-builds/thotd-recomp` | — |
| game files | runtime test on a real folder | not checked | — | Test with synthesized PE fixtures (no game bytes in repo) |

**Missing dependencies with no fallback:** none.
**Missing dependencies with fallback:** none. Real game files are only needed for a manual smoke test; the automated tests use fixtures.

## Validation Architecture

> `workflow.nyquist_validation` is `true` in `.planning/config.json`, so this section is required.

### Test Framework
| Property | Value |
|----------|-------|
| Framework | Zig built-in test runner (`std.testing`), zig 0.17.1 |
| Config file | none — Wave 0 adds the `test` step in `build.zig` |
| Quick run command | `zig build test` (planned) or `zig test src/pe/pe32.zig` |
| Full suite command | `zig build test && zig build && ./zig-out/bin/pe-recomp inspect <fixture.exe>` |

### Phase Requirements → Test Map
| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| BLD-03 | Clean-checkout build succeeds and prints the zig version | smoke | `rm -rf zig-out .zig-cache && zig build && zig build 2>&1 \| grep 0.17.1` | ❌ Wave 0 |
| INPUT-01 | `inspect` accepts a PE32 (magic 0x10b, machine 0x14c) and reads the folder | unit | `zig build test` (fixture PE) | ❌ Wave 0 |
| INPUT-01 | rejects a folder with no 32-bit PE executable with a message naming the file | unit | `zig build test` (non-PE bytes; PE64 magic 0x20b) | ❌ Wave 0 |
| INPUT-02 | valid config parses to the four D-04 lists | unit | `zig build test` (D-04 example verbatim) | ❌ Wave 0 |
| INPUT-02 | unknown key is an error naming file and key (D-05) | unit | `zig build test` | ❌ Wave 0 |
| INPUT-02 | config is data only: no evaluation of values | unit | `zig build test` (value with `$(...)` and `{{}}` stays a literal or errors) | ❌ Wave 0 |
| D-07 | non-system DLL imports listed with a required-module mark | unit | `zig build test` (fixture with import dir) | ❌ Wave 0 |
| D-01 | `analyze`/`lift` print "not implemented yet", non-zero exit | smoke | `./zig-out/bin/pe-recomp lift x; test $? -ne 0` | ❌ Wave 0 |
| Success 4 | a run on a game folder changes nothing in the repo | smoke | `git status --porcelain` before and after `inspect` on a fixture folder | ❌ Wave 0 |

### Sampling Rate
- **Per task commit:** `zig build test`
- **Per wave merge:** full suite above
- **Phase gate:** full suite green plus a clean `git status` after an `inspect` run, before `/gsd-verify-work`

### Wave 0 Gaps
- [ ] `build.zig` with `test` step — none exists yet
- [ ] `src/main.zig`, `src/inspect.zig`, `src/pe/pe32.zig`, `src/pe/imports.zig`, `src/config/toml.zig` — none exist
- [ ] PE fixture builder in test code (writes a minimal PE32 byte array into a temp dir); do **not** commit game bytes
- [ ] `.gitignore` — none exists

## Security Domain

> `security_enforcement` is enabled (absent = enabled; not set to false).

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | no | — (local CLI) |
| V3 Session Management | no | — |
| V4 Access Control | no | — (tool never writes into the game folder, D-02) |
| V5 Input Validation | yes | Bounds-checked PE reads (every offset and size against file length); strict TOML subset with unknown-key errors |
| V6 Cryptography | no | — (no hashing in Phase 1) |

### Known Threat Patterns for Zig CLI + PE + TOML

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Out-of-bounds read from crafted `e_lfanew`, section count, or RVA | Information disclosure / DoS | Check `e_lfanew + 4 + sizeof(FileHeader)` fits in the file, and every section header and import offset fits before indexing (Zig's slice bounds checks fire in Debug; still check explicitly for clear errors) |
| Integer overflow in `offset + size` | Tampering | Use `std.math` checked add / widened `u64` for sums; the thotd loader checks this (`watcom_sections.c:54`: `(uint64_t)roff + rsize > flen`) |
| Config code execution or evaluation | Elevation | Not possible in a data-only subset parser; reject unrecognised syntax rather than evaluating |
| Writing into the game folder | Tampering | Open game files read-only; no write call against the input path (D-02) |
| Path traversal via folder listing | Information disclosure | List entries of the given folder only; do not follow symlinks out of it (`Dir` iteration without recursion) |

## Sources

### Primary (HIGH confidence)
- `/usr/lib/zig/std/coff.zig` lines 1-130 (read), 196-201 (read), 1474-1478 (read) — PE header struct, `Magic` values, `I386`
- `/usr/lib/zig/std/Io/Dir.zig:1333-1352` (read) — `readFileAlloc(dir, io, sub_path, gpa, limit, ...)`
- `/usr/lib/zig/std/zon/parse.zig:208` — ZON parser exists (`fromSlice`), not TOML
- Local probes (this session): `zig version` → `0.17.1`; `zig build-exe` of the probe program → ran and printed `zig_version=0.17.1`; `zig test` → `All 1 tests passed.`
- `/home/galib/recomp-builds/thotd-recomp/build.zig:70-75` (read) — 0.17 `addExecutable` / `createModule` shape
- `/home/galib/recomp-builds/thotd-recomp/src/linux/watcom_sections.c:1-60` (read) — Watcom `VirtualSize` 0 and bounds check
- `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/runtime/native32/native32.c:340-351` (read) — `sec_size` fallback
- `/home/galib/recomp-builds/thotd-recomp/.gitignore` lines 12-13 (shell `cat`): `# Generated recompiled code (regenerate: uv run python scripts/lifter/run_lift.py)` / `src/recomp/gen/`
- `/home/galib/recomp-builds/pe-recomp/.planning/config.json` (read) — `nyquist_validation: true`, `security_enforcement: true`

### Secondary (MEDIUM confidence)
- `/home/galib/recomp-builds/thotd-recomp/README.md` (read) — the game is `thotd.exe` in a `game/` folder; `game/` is never committed; the launcher reads a `.cue` or a folder.

### Tertiary (LOW confidence)
- TOML syntax details (hex integers, inline tables) — training knowledge; see Assumptions Log.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — the Zig version and std APIs were probed locally.
- Architecture: MEDIUM — the layout is a recommendation; the `root_source_file` field name is unconfirmed until the first build.
- Pitfalls: HIGH for Watcom and gitignore (read from source and repo); MEDIUM for the TOML details.

**Research date:** 2026-12-15
**Valid until:** 2027-01-14 (30 days; re-check if zig is upgraded, since D-06 means zig may move)

## Assumptions Log

> Claims tagged `[ASSUMED]` in this research. The planner and discuss-phase use this section to identify decisions that need user confirmation before execution.

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | `createModule` takes `root_source_file` as a field, and `b.addTest(.{ .root_module = ... })` is the 0.17 test step | Code Examples (build sketch) | First `zig build` fails; fix is a one-line change |
| A2 | The TOML subset needs only tables, integers, integer arrays, inline tables in arrays, and strings | Standard Stack / Don't Hand-Roll | A config a game author writes uses a form the subset rejects; widen the grammar, not the rules |
| A3 | TOML accepts `0x`-prefixed hex integers with optional underscores, and inline tables inside arrays | Pitfall 6, Architecture | D-04's example would fail to parse; the test using D-04's example verbatim catches this |
| A4 | Windows system DLL starting list (kernel32, user32, gdi32, advapi32, winmm, ddraw, dsound, dinput) is complete enough for Phase 1 | Discretion | A system DLL shows as non-system; extend the list (discretion item) |
| A5 | `inspect` treats "data files" as the regular files in the executable's folder, non-recursive | Architecture | A game with data in subfolders is not listed; decide before planning |

## Open Questions (RESOLVED)

Resolved by the orchestrator. 1: D-07 lists delay-load DLLs too (locked as "every imported DLL"), read from the import and delay-load directories. 2: `AGENTS.md` and the roadmap no longer say pinned (D-06). 3: `inspect` reads every regular file in the executable's folder, non-recursive (A5).

1. **D-07 versus the phase boundary (RESOLVED).**
   - What we know: the phase boundary says "No PE parsing beyond identifying the file", but D-07 requires `inspect` to list imported non-system DLLs.
   - What's unclear: whether to read only the import directory (DLL names) now, or defer D-07.
   - Recommendation: read only the import directory's DLL names in Phase 1 (`src/pe/imports.zig`), with no thunks and no delay imports. Full import parsing stays in Phase 2. This is the smallest change that meets D-07.

2. **`AGENTS.md` still says the toolchain is pinned.**
   - What we know: `AGENTS.md:19` reads "Toolchain: zig 0.17.1 with its bundled LLVM, pinned — reproducible builds". D-06 says the toolchain is not pinned, and BLD-03 was updated to match.
   - What's unclear: whether the `AGENTS.md` constraint should change in this phase.
   - Recommendation: update that constraint in Phase 1 to match D-06 (the locked decision is newer), and state the change in the plan. Confirm before editing `AGENTS.md`, since it is a project instruction file.

3. **Data files in the game folder for `inspect` (success criterion 2).**
   - What we know: the criterion says `inspect` "reads the executable and data files".
   - What's unclear: whether "data files" means every regular file, or some extensions (`.dat`, `.cfg`, `.bin`).
   - Recommendation: list every regular file in the executable's folder (non-recursive) with its size, and leave filtering to Phase 2. This is Assumption A5.

## RESEARCH COMPLETE

**Phase:** 1 - Toolkit skeleton and game input
**Confidence:** HIGH for the Zig 0.17.1 API and PE facts; MEDIUM for the TOML subset design

### Key Findings
- Zig 0.17.1 is installed locally (`/usr/bin/zig`), and a probe program confirmed the 0.17 `main(init: std.process.Init)`, `std.Io` writer and `readFileAlloc` signatures, and the `builtin.zig_version_string` report (`0.17.1`).
- Zig std has no TOML parser (grep over `/usr/lib/zig/std` finds nothing). The config reader must be a hand-written strict subset, with no third-party package.
- The Watcom quirk is real: section size must be `VirtualSize` if non-zero, otherwise `SizeOfRawData` (thotd `native32.c:349-351`).
- The repo has no `.gitignore`; `src/recomp/gen/` is not ignored yet. The thotd rule to copy is `src/recomp/gen/`, and the plan should add `zig-out/`, `.zig-cache/` and `game/`.
- Two conflicts need a decision: D-07 requires an import walk that the phase boundary excludes, and `AGENTS.md` still says the toolchain is pinned.

### File Created
`/home/galib/recomp-builds/pe-recomp/.planning/phases/01-toolkit-skeleton-and-game-input/01-RESEARCH.md`

### Confidence Assessment
| Area | Level | Reason |
|------|-------|--------|
| Standard Stack | HIGH | Zig 0.17.1 probed locally; no packages |
| Architecture | MEDIUM | Layout is a recommendation; build field names unconfirmed until first build (A1) |
| Pitfalls | HIGH | Watcom and gitignore facts read from source and repo |

### Open Questions
1. D-07 needs an import-directory read that the phase boundary excludes (decide: read DLL names only in Phase 1).
2. `AGENTS.md:19` still says the toolchain is pinned; D-06 says it is not (update it in this phase, after confirming).
3. Which files count as "data files" for `inspect` (recommendation: all regular files, non-recursive).

### Ready for Planning
Research complete. The planner can now create PLAN.md files. The file is written but not committed.
