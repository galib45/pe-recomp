---
phase: 01-toolkit-skeleton-and-game-input
plan: 02
subsystem: config
tags: [zig, toml, config, parser, errors, readme]

requires:
  - phase: 01-01
    provides: "pe-recomp executable, subcommand dispatch, Diag out-parameter pattern"
provides:
  - "strict TOML subset parser (src/config/toml.zig) with named unsupported constructs"
  - "typed per-game Config with unknown-table and unknown-key errors (src/config/config.zig)"
  - "config.parse(gpa, file, source, diag) and config.load(io, gpa, path, diag)"
  - "README: build, test, config format, supported TOML subset, inspect, reset"
affects: [01-03, 01-04, phase-2]

tech-stack:
  added: []
  patterns:
    - "Diag out-parameter for config and parse errors (Zig error sets carry no payload)"
    - "ConfigError copies the key into its own buffer so it outlives the parser arena"
    - "All parsed output lives in one arena owned by the returned value"

key-files:
  created:
    - src/config/toml.zig
    - src/config/config.zig
    - README.md
  modified:
    - src/main.zig

key-decisions:
  - "config.parse and config.load take a *ConfigError diag and return Failure!Config; the plan's 'returns ConfigError' is carried by the diag because error sets cannot hold a payload"
  - "toml.parse does not take a file name; config.parse sets the file on every error"
  - "Keys and strings are copied into the document arena, so no diagnostic refers to freed memory"
  - "Arrays may span lines and contain comments, and a trailing comma is accepted. This is valid TOML inside the subset, so it is supported rather than rejected"
  - "The 1 MiB cap is enforced twice: load reads with a limit of 1 MiB + 1 byte, and parse rejects a source larger than 1 MiB before the TOML parser runs"
  - "A top-level key before any [table] header is a syntax error. Config has no root-level keys"
  - "An empty array is its own value kind, so it is accepted for any list type"

patterns-established:
  - "Unsupported-construct errors: `config: unsupported TOML construct: <name> (<file>:<line>)`"
  - "Schema errors: `config: <file>: <table.key>: <reason>`; syntax errors add `:<line>` after the file"
  - "Parser tests use a Zig multi-line string literal for the input and a named test per behavior"

requirements-completed: [INPUT-02, BLD-03]

coverage:
  - id: D1
    description: "The D-04 example parses verbatim to 1 entry point, 1 seed, 1 skip range and 1 stub name"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/config/config.zig#config: the D-04 example parses verbatim"
        status: pass
    human_judgment: false
  - id: D2
    description: "An unknown key or unknown table is an error naming the file and key"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/config/config.zig#config: an unknown key in a known table names file and table.key"
        status: pass
      - kind: unit
        ref: "src/config/config.zig#config: an unknown table names the table"
        status: pass
    human_judgment: false
  - id: D3
    description: "Command-like and template-like values are rejected or kept as literal text; nothing is spawned"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/config/toml.zig#toml: command-like and template-like text is data, not evaluated"
        status: pass
      - kind: command
        ref: "! grep -rnE 'std\\.process|spawn|Child|system\\(' src/config/"
        status: pass
    human_judgment: false
  - id: D4
    description: "Valid TOML outside the subset is reported by construct name and line"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/config/toml.zig#toml: valid TOML outside the subset is reported by construct name"
        status: pass
      - kind: unit
        ref: "src/config/toml.zig#toml: negative integer and escape sequences are named unsupported constructs"
        status: pass
      - kind: unit
        ref: "src/config/config.zig#config: an unsupported construct formats as file and line"
        status: pass
    human_judgment: false
  - id: D5
    description: "A config file over 1 MiB is rejected with its path and reason before parsing"
    requirement: INPUT-02
    verification:
      - kind: unit
        ref: "src/config/config.zig#config: a file over 1 MiB is rejected before parsing"
        status: pass
    human_judgment: false
  - id: D6
    description: "README documents build, test, inspect --config, config format, supported subset, unsupported constructs and reset"
    requirement: BLD-03
    verification:
      - kind: command
        ref: "grep checks for reset command, 0x00401000, zig build test, 'Supported TOML subset'; AGENTS.md zig pin gate"
        status: pass
    human_judgment: false

metrics:
  duration: "not measured"
  completed: 2026-12-15
  started: "not recorded"
  ended: 2026-12-15T15:29:20Z
  tasks: 3
  files: 4
actuals:
  tokens: 9210    # chars/4 over toml.zig + config.zig + README.md (36842 chars); main.zig not counted
  tasks: 3
  commits: 3     # MEASURED: git rev-list --count 89df8f6..HEAD
plan_head_before: 89df8f6
plan_head_after: 4e63c47d527d288e67deb774cd2667076efa0316
status: complete
---

# Phase 1 Plan 02: Per-game config and README Summary

**Strict TOML-subset config reader: the D-04 lists parse into a typed Config, unknown keys and tables fail with file and key, valid TOML outside the subset fails by construct name, and the README documents build, test, config and reset**

## Performance

- **Duration:** not measured
- **Completed:** 2026-12-15T15:29:20Z
- **Tasks:** 3
- **Files:** 4 (3 created, 1 modified)

## Accomplishments

- The D-04 example from 01-CONTEXT parses verbatim to entry point `0x401000`, seed `0x402340`, skip range `0x410000-0x410100` and stub `ExitProcess`.
- `[entry] pionts = [1]` fails with `config: <file>: entry.pionts: unknown key`. `[patches]` fails naming `patches`.
- `points = [ $(rm -rf x) ]` is a syntax error. `names = ["{{x}}"]` is the literal string `{{x}}`. Nothing in `src/config/` spawns a process or evaluates text.
- Valid TOML outside the subset is reported by name with its line: float, date, time, dotted key, multi-line string, nested inline table, negative integer, and escapes other than `\"` and `\\`.
- Config files over 1 MiB are rejected with `config file exceeds 1 MiB` before parsing.
- 20 new tests pass (11 toml, 9 config). Each group was written first and confirmed failing before its implementation. Total: 34/34 under `zig build test` (14 from plan 01 plus 20).

## Task Commits

1. **Task 1: Strict TOML subset parser** - `6c60b17` (feat)
2. **Task 2: Typed Config with unknown-key and unsupported-construct errors** - `8f71ee1` (feat)
3. **Task 3: README with build, test, config, inspect and reset** - `4e63c47` (docs)

**Plan metadata:** recorded in the docs commit that adds this file (see git log).

## Files Created/Modified

- `src/config/toml.zig` - single-pass cursor parser, `Document`/`Table`/`Entry`/`Value`, `ParseError` with kind, line, key, construct and reason
- `src/config/config.zig` - `Config`, `Range`, `ConfigError` with `format`, `parse`, `load`; maps the four D-04 tables
- `src/main.zig` - test block imports `config/toml.zig` and `config/config.zig`
- `README.md` - build, test, inspect, config format, supported subset, unsupported constructs, generated output, reset

## Decisions Made

- **Diag out-parameter for errors.** `parse` and `load` take `*ConfigError` and return `Failure!Config`, where `Failure = error{ ConfigInvalid, OutOfMemory }`. Zig error sets carry no payload, so this follows the pattern from 01-01.
- **Key copied into the diagnostic.** `ConfigError.key_buf` holds the key text, so a returned error stays valid after the parser arena is freed.
- **Multi-line arrays accepted.** Arrays may span lines and contain comments, and may end with a trailing comma. Plan text did not mention this; it is valid TOML inside the subset, so it is supported.
- **Empty array is its own kind** (`empty_array`), accepted for any list type.
- **Size cap in two places.** `load` reads with `.limited(1 MiB + 1)`. `parse` also rejects a source over 1 MiB before the TOML parser runs.
- **Root-level keys are errors.** A key before any `[table]` header is a syntax error.

## Deviations from Plan

### Auto-fixed Issues

None. No bugs or missing critical functionality were found during execution, and no blocking issues came up.

### Plan-text differences (followed the code and the rules)

**1. Escape test input for `\u`.** Plan Test 10 says `names = ["A"]` produces `escape sequence \u`. A bare `"A"` contains no escape, so the test uses `"A"`, which is the input that actually produces that error.

**2. Eleven toml tests, not ten.** The bare-word syntax-error case is its own test (`a bare word is a syntax error with line and key`), separate from the named unsupported-constructs test.

**3. Verify gate matches a test fixture.** The plan's `! grep -nE "writeFile|createFile|read_write" src/config/config.zig` matches one line: the 1 MiB test writes its fixture with `tmp.dir.writeFile` into `std.testing.tmpDir`. The production code has zero matches. This is the same situation as 01-01 deviation 5. The test is kept because it is the only test that exercises `load`'s read-side cap.

**4. Signatures carry a diagnostic.** The plan wrote `parse(gpa, file, source)` returning `ConfigError`. The implementation is `parse(gpa, file, source, diag)` and `load(io, gpa, path, diag)`, returning `Failure!Config`. See Decisions.

**Total deviations:** 0 auto-fixed, 4 plan-text differences (3 notes, 1 signature).
**Impact on plan:** None on behaviour. Every must-have truth is covered by a named test.

## Verification

Final run, after all three commits, from a clean state:

```
$ rm -rf zig-out .zig-cache && zig build      -> zig 0.17.1, exit 0
$ ./zig-out/bin/pe-recomp --version          -> pe-recomp zig 0.17.1
$ zig build test --summary all               -> 34/34 tests passed, exit 0
$ ! grep -rnE "std\.process|spawn|Child|system\(" src/config/   -> no match, pass
$ ! grep -nE "(Zig|zig) 0\.17\.1[^|]*\bpin|\bpin[^|]*(Zig|zig) 0\.17\.1" AGENTS.md  -> no match, pass
$ grep README.md for reset command, 0x00401000, zig build test, "Supported TOML subset", "not pinned"  -> all present
```

Plan verify commands were run with `set -o pipefail && ...` and no pipes, so the exit status is the command's own.

## Known Stubs

None. The RED-step stubs were replaced by the implementations before commit. `grep -rn STUB src/` returns nothing.

## Threat Flags

None. The parser reads a config file as data. No new network endpoint, auth path, file-write path, or process spawn was added.

## Self-Check: PASSED

- Files exist: `src/config/toml.zig`, `src/config/config.zig`, `src/main.zig`, `README.md`.
- Commits exist as ancestors of HEAD: `6c60b17`, `8f71ee1`, `4e63c47`.
- `.planning/config.json` was not committed (still unstaged).
- STATE.md and ROADMAP.md were not updated, per the executor instructions.

## Next Phase Readiness

- Plan 01-04 wires `--config <file>` into `inspect` by calling `config.load(io, gpa, path, &diag)`.
- The config API is `Config`, `Range`, `ConfigError` (with `format`), `Failure`, `parse` and `load`. Field names are what game projects will code against, so renames are costly from here.
- No blockers.

---
*Phase: 01-toolkit-skeleton-and-game-input*
*Completed: 2026-12-15*
