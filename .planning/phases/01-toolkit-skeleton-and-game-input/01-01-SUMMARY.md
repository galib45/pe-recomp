---
phase: 01-toolkit-skeleton-and-game-input
plan: 01
subsystem: cli
tags: [zig, build, cli, pe32, inspect]

requires: []
provides:
  - "pe-recomp executable built by zig build, reports the zig version it used"
  - "subcommand dispatch with reserved analyze and lift names"
  - "inspect <exe>: PE32 identification, one-line rejections, folder listing"
affects: [01-02, 01-03, 01-04, phase-2]

tech-stack:
  added: []
  patterns:
    - "subcommand table in src/main.zig; handlers take Ctx and args"
    - "inspect.runWith takes writers and returns an exit code; tests read Writer.Allocating"
    - "bounds-checked PE reads with u64 arithmetic; Diag out-param carries values for reasons"

key-files:
  created:
    - build.zig
    - .gitignore
    - src/main.zig
    - src/inspect.zig
    - src/pe/pe32.zig
  modified: []

key-decisions:
  - "No build.zig.zon: zig 0.17.1 builds without a package manifest, so none was created (no minimum_zig_version pin, per D-06)"
  - "identify takes a Diag out-parameter because Zig error sets carry no payload; reason(err, diag, buf) formats the machine and magic values"
  - "inspect rejects a directory with stat before any read; a directory is never read as an executable"
  - "The optional-header magic bounds check is folded into the PE-header-offset check (e_lfanew + 26 <= len), so no extra reason string was needed"

patterns-established:
  - "Rejection line format: inspect: <path>: rejected: <reason>, exit 1"
  - "Reserved subcommands print '<name>: not implemented yet' to stderr and exit 3"
  - "Test fixtures are built in memory by pe32.fixture and written only into std.testing.tmpDir"

requirements-completed: [BLD-03, INPUT-01]

coverage:
  - id: D1
    description: "Clean zig build exits 0 and prints the zig version; --version prints pe-recomp zig <version>"
    requirement: BLD-03
    verification:
      - kind: command
        ref: "rm -rf zig-out .zig-cache && zig build; ./zig-out/bin/pe-recomp --version"
        status: pass
    human_judgment: false
  - id: D2
    description: "inspect identifies PE32 (magic 0x10b, machine 0x14c) and prints machine and magic"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect prints machine and magic for a PE32 fixture in a temp folder"
        status: pass
    human_judgment: false
  - id: D3
    description: "inspect rejects PE32+, non-PE files, short files and directories with the consistent rejection line"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/pe32.zig#identify rejects magic 0x20b as 64-bit PE32+"
        status: pass
      - kind: command
        ref: "./zig-out/bin/pe-recomp inspect /usr/bin/ls"
        status: pass
    human_judgment: false
  - id: D4
    description: "inspect lists the executable folder sorted, non-recursive, skipping symlinks and subdirectories"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect lists the executable folder sorted and non-recursively"
        status: pass
      - kind: unit
        ref: "src/inspect.zig#inspect does not list a symlink inside the executable folder"
        status: pass
    human_judgment: false
  - id: D5
    description: "analyze and lift print not implemented yet and exit 3; unknown names exit 2"
    verification:
      - kind: command
        ref: "./zig-out/bin/pe-recomp lift x; ./zig-out/bin/pe-recomp bogus"
        status: pass
    human_judgment: false

metrics:
  duration: "about 40 min"
  completed: 2026-12-15
  started: 2026-12-15T14:50:00Z
  ended: 2026-12-15T15:23:32Z
  tasks: 3
  files: 5
actuals:
  tokens: 0
  tasks: 3
  commits: 3
plan_head_before: e83ee45
plan_head_after: 3e7b62461e21ffc23dfb7b1421d75d8dc4498142
status: complete
---

# Phase 1 Plan 01: Toolkit skeleton and PE32 inspect Summary

**Buildable pe-recomp CLI with subcommand dispatch, and `inspect` that identifies 32-bit PE files and lists their folder, with one consistent rejection line for everything else**

## Performance

- **Duration:** about 40 min
- **Started:** 2026-12-15T14:50:00Z (approximate)
- **Completed:** 2026-12-15T15:23:32Z
- **Tasks:** 3
- **Files created:** 5

## Accomplishments

- `zig build` builds `pe-recomp` from a clean state, prints `zig 0.17.1`, and `--version` prints `pe-recomp zig 0.17.1`.
- `inspect <exe>` accepts PE32 (machine 0x14c, magic 0x10b) and prints `file`, `size`, `machine`, `magic`, then one `data=` line per regular file in the folder, sorted, with `exe=true` on the executable and `data_files=<n>`.
- Every rejection prints `inspect: <path>: rejected: <reason>` with the specific reason and exits 1, including PE32+, missing MZ, out-of-range PE header, missing PE signature, wrong machine, wrong magic and directory arguments.
- `analyze` and `lift` print `not implemented yet` and exit 3. Unknown names exit 2.
- 14 unit tests pass under `zig build test`. Ten were written first and confirmed failing (RED), then implemented; the three folder-listing tests were written first in the same way.

## Task Commits

1. **Task 1: build, dispatch and ignore rules** - `4c6dad8` (feat)
2. **Task 2: PE32 identification through inspect** - `a6ba88a` (feat)
3. **Task 3: folder listing and directory rejection** - `3e7b624` (feat)

**Plan metadata:** recorded in the docs commit that adds this file (see git log).

## Files Created/Modified

- `build.zig` - executable `pe-recomp`, `run` and `test` steps, zig version report at configure time
- `.gitignore` - `zig-out/`, `.zig-cache/`, `src/recomp/gen/`, `game/`
- `src/main.zig` - argv parsing, subcommand table, `Ctx` passed to handlers, `--version`, exit codes
- `src/inspect.zig` - `runWith`: stat, reject directories, read read-only, identify, print, list folder
- `src/pe/pe32.zig` - `identify`, `reason`, `Diag`, and the in-memory PE32 fixture builder used by tests

## Decisions Made

- **No `build.zig.zon`.** Zig 0.17.1 builds without a manifest, so none was created. No `minimum_zig_version` was added (D-06).
- **`Diag` out-parameter for rejection values.** Zig error sets cannot carry payloads, so `identify(bytes, &diag)` records machine and magic, and `reason(err, diag, buf)` formats them. This changes the plan's `identify(bytes) IdentifyError!Info` signature.
- **Directory check before read.** `inspect` stats the argument first, so a directory is never read as an executable.
- **Optional-header magic bound folded into the offset check.** The check is `e_lfanew + 26 <= len`, covering the PE signature, COFF header and magic. A truncated optional header reports "PE header offset is outside the file". No extra reason string was added.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 3 - Blocking] `b.args` does not exist in Zig 0.17**
- **Found during:** Task 1 (first `zig build`)
- **Issue:** `build.zig` referenced `b.args`, which was removed in 0.17. The build failed at configure time.
- **Fix:** Removed the argument-forwarding line. The `run` step still exists; it forwards no arguments. Argument forwarding is not needed by this plan.
- **Files modified:** build.zig
- **Verification:** `zig build` exits 0; `zig build run` step is defined.
- **Committed in:** 4c6dad8

**2. [Rule 3 - Blocking] Zig 0.17 rejects `[_]u8{0} ** n` in test fixtures**
- **Found during:** Task 2 (RED run)
- **Issue:** The array-repeat form does not compile in 0.17.1.
- **Fix:** Used `var b: [n]u8 = @splat(0);`.
- **Files modified:** src/pe/pe32.zig, src/inspect.zig
- **Committed in:** a6ba88a, 3e7b624

**3. [Rule 1 - Bug] Plan verify pipeline returns 3 under `set -o pipefail`**
- **Found during:** Task 1 verification
- **Issue:** The plan's `<automated>` command runs `./zig-out/bin/pe-recomp analyze x 2>&1 | grep "not implemented yet"` after `set -o pipefail`. The pipeline's status is analyze's reserved exit code 3, so the command fails even though the text matches.
- **Fix:** Verified the same conditions separately with output redirected to a file: analyze exits 3 with the text present, lift exits 3, bogus exits 2. The code is unchanged. The plan's command should drop `pipefail` or read the exit code separately.
- **Files modified:** none
- **Verification:** see the final verification output below.

**4. [Rule 2 - Missing critical] `inspect` with no path**
- **Found during:** Task 2
- **Issue:** The plan did not say what `inspect` does with no path argument.
- **Fix:** Print a usage line to stderr and exit 2.
- **Committed in:** a6ba88a

### Verify gate and acceptance deviations

**5. Task 3 write gate matches test-fixture writes.** The plan's grep for `createFile|writeFile|read_write|write_only` in `src/inspect.zig` matches the tests' calls to `tmp.dir.writeFile`. Those writes create fixtures inside `std.testing.tmpDir` and never touch a game folder. Above the first test, the production code has zero matches. The gate is met in intent but not literally.

**6. Entry point name.** The plan's key link reads "inspect.run". The dispatch calls `inspect.runWith` through `inspectHandler` in `src/main.zig`. The behaviour matches the plan's wording.

**Total deviations:** 4 auto-fixed (2 blocking, 1 bug, 1 missing critical), 2 verify/naming notes.
**Impact on plan:** No scope creep. The behaviour and the rejection list match the plan. The only signature change is the Diag out-parameter, which Zig's error model requires.

## Verification

Final run, after all three commits, from a clean state:

```
$ rm -rf zig-out .zig-cache && zig build      -> zig 0.17.1, exit 0
$ zig build test --summary all               -> 14/14 tests passed
$ ./zig-out/bin/pe-recomp --version          -> pe-recomp zig 0.17.1
$ ./zig-out/bin/pe-recomp lift x             -> exit 3
$ ./zig-out/bin/pe-recomp analyze x          -> pe-recomp: analyze: not implemented yet, exit 3
$ ./zig-out/bin/pe-recomp bogus              -> exit 2
$ inspect <PE32 folder>                      -> file, size, machine=0x14c, magic=0x10b, data=... exe=true, data_files=2, exit 0
$ inspect /usr/bin/ls                        -> inspect: /usr/bin/ls: rejected: not a PE file: missing MZ signature, exit 1
$ inspect <empty dir>                        -> inspect: <dir>: rejected: not a PE file: is a directory; pass the executable path, exit 1
$ git status --porcelain --ignored           -> zig-out/ and .zig-cache/ ignored; no other untracked files
```

Commit 4c6dad8 (Task 1 alone) also builds from `git archive` and reports `pe-recomp zig 0.17.1`.

The PE32+ rejection through the binary is covered by the named unit test `identify rejects magic 0x20b as 64-bit PE32+` and the `inspect` test that uses a PE32+ fixture. It was not run against a separate file by hand.

## Issues Encountered

- Task 2 and Task 3 commits were rebuilt from the working tree in their final form and in reconstructed intermediate form (Task 1 `main.zig` stub, Task 2 `inspect.zig` without the listing). Each intermediate commit was staged as an exact blob, not by stash, and the Task 1 commit was checked by building its export. Task 2 was not separately built from its export.

## Self-Check: PASSED

- Files exist: `build.zig`, `.gitignore`, `src/main.zig`, `src/inspect.zig`, `src/pe/pe32.zig` (verified by the build and test runs above).
- Commits exist: `4c6dad8`, `a6ba88a`, `3e7b624` are ancestors of HEAD (`git log` above).
- `.planning/config.json` was not committed (still unstaged).

## Next Phase Readiness

- Plan 01-02 can extend `inspect` and `src/pe/`. It should keep the rejection-line format and the `Diag` pattern.
- No blockers.

---
*Phase: 01-toolkit-skeleton-and-game-input*
*Completed: 2026-12-15*
