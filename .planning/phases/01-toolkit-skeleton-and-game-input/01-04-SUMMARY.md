---
phase: 01-toolkit-skeleton-and-game-input
plan: 04
subsystem: cli
tags: [zig, inspect, config, cli, tdd, clean-tree]

requires:
  - phase: 01-01
    provides: "inspect.runWith, identify with Diag, rejection-line format"
  - phase: 01-02
    provides: "config.load, config.parse, ConfigError.format"
  - phase: 01-03
    provides: "section table, import and delay DLL names, required-module lines"
provides:
  - "inspect --config <file>: loads the per-game config after the exe is accepted"
  - "default pe-recomp.toml beside the executable, else config=none"
  - "config count line and entry/seed/skip/stub lines after the file summary"
affects: [phase-2]

tech-stack:
  added: []
  patterns:
    - "inspect parses options after the path; usage errors (exit 2) are reported before any file is read"
    - "config is loaded before stdout is written, so a config error leaves stdout empty"

key-files:
  created: []
  modified:
    - src/inspect.zig

key-decisions:
  - "Config is read only after identify and the layout/DLL reads succeed, so a rejected exe never reads a config"
  - "Config output is printed after the folder listing, so the file summary comes first"
  - "A missing --config path is a load error (exit 1: config: <path>: cannot read file), not a usage error"
  - "A repeated --config is a usage error (exit 2)"

patterns-established:
  - "Config block format: config=<path> | config=none, the count line, then entry=0x%08x, seed=0x%08x, skip=0x%08x-0x%08x, stub=<name>"

requirements-completed: [INPUT-02]

coverage:
  - id: D1
    description: "--config loads the file and prints the count line and one line per entry, seed, skip range and stub"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect --config prints the count line and one line per config entry"
        status: pass
    human_judgment: false
  - id: D2
    description: "Without --config, pe-recomp.toml beside the exe is loaded; if absent, config=none"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect loads pe-recomp.toml beside the executable when no --config is given"
        status: pass
      - kind: unit
        ref: "src/inspect.zig#inspect prints config=none when no pe-recomp.toml is beside the executable"
        status: pass
      - kind: command
        ref: "fixture folder run with default pe-recomp.toml (Task 2 check)"
        status: pass
    human_judgment: false
  - id: D3
    description: "Invalid config exits 1 with config: <file>: <key>: <reason>; unsupported construct names the construct and line"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect --config with an unknown key prints the file and key and exits 1"
        status: pass
      - kind: unit
        ref: "src/inspect.zig#inspect --config with a negative integer prints the unsupported construct and exits 1"
        status: pass
      - kind: command
        ref: "plan Task 1 <automated> command (entry.pionts, exit 1)"
        status: pass
    human_judgment: false
  - id: D4
    description: "A rejected exe is identified first and never reads a config"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect rejects a non-PE exe before reading an invalid config"
        status: pass
    human_judgment: false
  - id: D5
    description: "--config with no path returns 2 with a usage message"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/inspect.zig#inspect --config with no following path returns 2 with a usage message"
        status: pass
    human_judgment: false
  - id: D6
    description: "inspect leaves git status unchanged on a fixture folder and on a rejected file (ROADMAP criterion 4)"
    requirement: INPUT-02
    verification:
      - kind: command
        ref: "Task 2 check: git status --porcelain before/after diffs, both empty"
        status: pass
    human_judgment: false
  - id: D7
    description: "Real game folder output matches expectations (checkpoint)"
    requirement: INPUT-01
    verification:
      - kind: human
        ref: "user ran inspect on their extracted game folder: 8 sections, 11 import DLLs, gamebios.dll required, 39 data files, config=none"
        status: pass
    human_judgment: true

metrics:
  duration: "not measured"
  completed: 2026-12-15
  tasks: 2
  files: 1
actuals:
  tokens: 0       # not measured for this plan
  tasks: 2        # Tasks 1 and 2 (Task 3 is the human checkpoint)
  commits: 1      # MEASURED: git rev-list --count 5aa1a73..HEAD (before this SUMMARY commit)
plan_head_before: 5aa1a73
plan_head_after: daac1c8de868e35e54695fe4fe29611b3f563e28
status: complete
---

# Phase 1 Plan 04: --config wiring and clean-tree check Summary

**`inspect --config` and the default `pe-recomp.toml` load the per-game config after the exe is accepted, print the count and entry lines, and leave the repo clean; the user confirmed the output on their real game folder**

## Performance

- **Duration:** not measured
- **Tasks:** 2 automated, 1 human checkpoint (approved)
- **Files:** 1 modified (`src/inspect.zig`)

## Accomplishments

- `inspect <exe> --config <file>` loads the file and prints `config=<path>`, the count line `config.entry_points=N config.seeds=N config.skip_ranges=N config.stub_names=N`, then `entry=0x%08x`, `seed=0x%08x`, `skip=0x%08x-0x%08x` and `stub=<name>` lines.
- With no `--config`, `pe-recomp.toml` beside the exe is loaded if present; otherwise the output has `config=none`.
- Config errors exit 1 with `config: <file>: <key>: <reason>`, or `config: unsupported TOML construct: <construct> (<file>:<line>)`. The config is loaded before any stdout is written, so a config error leaves stdout empty.
- 7 new tests pass. `zig build test`: 61/61.
- Real game folder (user's extracted thotd game): 8 sections with the raw-size fallback where VirtualSize is 0, 11 import DLLs (10 system, `gamebios.dll` as required with its `required module:` line), 39 data files, `config=none`.

## Task Commits

1. **Task 1: `--config` flag and default `pe-recomp.toml` in inspect** - `daac1c8` (feat)
2. **Task 2: clean-tree check on a fixture folder outside the repo** - no commit (check only; no file edited)

**Plan metadata:** this SUMMARY is committed as a separate docs commit (see git log).

## TDD Evidence (Task 1)

- **RED:** the seven named tests were written first and run before any implementation. Six failed (`expected 1, found 0` and `expected 2, found 0`, plus the config-line assertions). The seventh, `inspect rejects a non-PE exe before reading an invalid config`, passed at RED because the code never read a config. It stays in the suite as a guard for the ordering rule (identify before config).
- **GREEN:** after implementing argument parsing, the default lookup, the config load and the printers, `zig build test --summary all` gave **61/61 passed** (54 from earlier plans plus 7).
- **Plan verify command:** passed after GREEN. An invalid config exits 1 and prints `config: <path>: entry.pionts: unknown key`.

## Task 2: Clean-tree check

Fixture folder under `mktemp`, outside the repo: a PE32 `game.exe` (376 bytes), a data file, and a D-04 `pe-recomp.toml`.

```
fixture_rc=0                       # inspect game.exe succeeded
import_dll=none                    # no import directory in the fixture
config.entry_points=1 config.seeds=1 config.skip_ranges=1 config.stub_names=1
DIFF_FIXTURE_EMPTY                 # git status --porcelain identical before and after
ls_rc=1                            # inspect /usr/bin/ls rejected
DIFF_LS_EMPTY                      # git status --porcelain identical before and after
```

The only `git status` entry before and after was `M .planning/config.json`, which was left uncommitted as instructed. The temp folder was deleted afterward. Both diffs were empty, so ROADMAP success criterion 4 holds for automated runs.

The fixture folder listing also showed two files my check created (`before`, `out`), because the check wrote its capture files into the fixture folder. These were not repo files and do not affect the result.

## Checkpoint outcome

**Approved.** The user ran `./zig-out/bin/pe-recomp inspect` on their own extracted game folder (outside the repo). Output matched expectations:

- 8 sections, with the raw-size fallback shown where VirtualSize is 0
- 11 import DLLs: 10 system, and `gamebios.dll` as `kind=required` with its `required module:` line
- 39 data files listed
- `config=none` (no `pe-recomp.toml` beside the exe)

The user's game folder was not copied into the repo, and no game bytes were committed.

## Deviations from Plan

### Plan-text differences

**1. `src/main.zig` not changed.** The plan lists `src/main.zig` in `files_modified` and describes forwarding arguments after the exe path. The existing dispatch (`inspectHandler`) already passes `argv[1..]` to `inspect.runWith`, so the forwarding needed no change. Only `src/inspect.zig` was edited.

**2. Missing `--config` path is exit 1, not 2.** `--config` with no following path (no value) returns 2 with usage, as the plan requires. A path that is given but does not exist is a load error (`config: <path>: cannot read file`, exit 1). This follows the plan's "config errors exit 1" rule.

**3. Usage messages for `--config`.** The missing-path usage line now mentions `[--config <file>]`. Repeated `--config` and unknown arguments are usage errors (exit 2). The plan did not specify these; they are added for strictness and cause no change in the required behaviour.

**4. Extra test for the ordering rule.** The non-PE guard test was added beyond the plan's seven behaviours to lock in identify-before-config. It was an addition, and it passed at RED because the behaviour already held.

**5. Config block placement.** The plan says the config lines come "after the file summary". They print after the folder listing, which is the end of the file summary, and the config is loaded before stdout is written so that a config error leaves stdout empty.

No auto-fixes (Rules 1 to 3) were needed.

## Verification

```
$ zig build test --summary all            -> 61/61 tests passed, exit 0
$ zig build                               -> exit 0
$ plan Task 1 automated verify            -> passed (entry.pionts, exit 1, bad.toml named)
$ Task 2 clean-tree check                 -> both git status diffs empty
$ user checkpoint on real game folder    -> approved
```

## Self-Check

- Files: `src/inspect.zig` exists and is modified in commit `daac1c8`.
- Commit: `daac1c8` is an ancestor of HEAD.
- `.planning/config.json` was not committed (still unstaged).
- STATE.md, ROADMAP.md and REQUIREMENTS.md were not updated, per the instructions.

## Self-Check: PASSED

## Next Phase Readiness

- Phase 2 can call `config.load` from `inspect` or from the lifter. The config block format is now fixed.
- `REQUIREMENTS.md` still needs the INPUT-02 checkbox updated by the orchestrator (it was not edited here).
- No blockers.

---
*Phase: 01-toolkit-skeleton-and-game-input*
*Completed: 2026-12-15*
