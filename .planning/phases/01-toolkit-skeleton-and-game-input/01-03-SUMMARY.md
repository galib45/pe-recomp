---
phase: 01-toolkit-skeleton-and-game-input
plan: 03
subsystem: pe
tags: [zig, pe32, sections, imports, delay-load, inspect, watcom]

requires:
  - phase: 01-01
    provides: "identify with Diag out-parameter, rejection-line format, inspect.runWith"
  - phase: 01-02
    provides: "config parser (unrelated to this plan; no code dependency)"
provides:
  - "readLayout: section table and data directories with u64 bounds checks"
  - "effectiveSectionSize with the Watcom VirtualSize-0 fallback; rvaToOffset"
  - "listDllNames: import and delay-load DLL names only, system list, case-insensitive dedup"
  - "inspect: section=, import_dll= and required module: lines"
affects: [01-04, phase-2]

tech-stack:
  added: []
  patterns:
    - "Layout owns its section and directory slices; Layout.deinit frees them"
    - "inspect reads and validates the layout and DLL names before printing anything to stdout"
    - "build/importImage: in-memory PE32 fixture builder for tests (no game bytes)"

key-files:
  created:
    - src/pe/imports.zig
  modified:
    - src/pe/pe32.zig
    - src/inspect.zig
    - src/main.zig

key-decisions:
  - "Dedup is case-insensitive over the import list then the delay list; the first occurrence keeps its position and kind"
  - "The DLL list is capped at 4096 names. The dedup scan is quadratic, so the cap bounds work on crafted input (T-01-07)"
  - "NumberOfRvaAndSizes is clamped to 16, matching the Windows loader; larger values read 16 entries"
  - "Only name fields and the delay Attributes bit are read. No thunk, IAT or delay function entry is touched (Phase 2)"

patterns-established:
  - "Import rejection line: inspect: <path>: rejected: <imports.reason(err)>, exit 1"
  - "Layout rejection line: inspect: <path>: rejected: <pe32.layoutReason(err)>, exit 1"
  - "Import-walk fixture: .text at RVA 0x1000 holds names; .idata at RVA 0x2000 holds descriptors"

requirements-completed: [INPUT-01]

coverage:
  - id: D1
    description: "Section table is parsed in table order; a zero VirtualSize falls back to SizeOfRawData; RVAs map to file offsets"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/pe32.zig#sections: a two-section fixture returns .text then .idata in table order"
        status: pass
      - kind: unit
        ref: "src/pe/pe32.zig#effectiveSectionSize uses VirtualSize when non-zero and SizeOfRawData when it is zero"
        status: pass
      - kind: unit
        ref: "src/pe/pe32.zig#rvaToOffset maps an RVA inside a section to its file offset and misses outside it"
        status: pass
      - kind: unit
        ref: "src/inspect.zig#inspect shows the Watcom fallback when a section has VirtualSize 0"
        status: pass
    human_judgment: false
  - id: D2
    description: "Out-of-file section ranges, a 0xFFFF section count and truncated data directories are rejected, not read"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/pe32.zig#a section whose raw range exceeds the file is rejected with TruncatedSections"
        status: pass
      - kind: unit
        ref: "src/pe/pe32.zig#a section count of 0xFFFF in a 512-byte file is rejected with TruncatedSections"
        status: pass
    human_judgment: false
  - id: D3
    description: "Data directories: 16 entries with import at 1 and delay at 13; NumberOfRvaAndSizes 0 gives none"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/pe32.zig#data directories: 16 entries with import at 1 and delay at 13; a zero count gives none"
        status: pass
    human_judgment: false
  - id: D4
    description: "Every imported DLL, import or delay, is listed with system or required kind (D-07)"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/imports.zig#import walk: two import descriptors return both names in order, system then required"
        status: pass
      - kind: unit
        ref: "src/pe/imports.zig#delay names are listed with their kinds, and a name in both lists is returned once"
        status: pass
      - kind: unit
        ref: "src/inspect.zig#inspect prints sections, DLL kinds and required modules for import and delay tables"
        status: pass
    human_judgment: false
  - id: D5
    description: "Import and delay walks are bounded: RVA outside every section, name past the file end, 256-byte name cap, truncated directory"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/imports.zig#import RVA outside every section returns ImportRvaOutOfRange"
        status: pass
      - kind: unit
        ref: "src/pe/imports.zig#import name RVA past the file end returns NameOutOfRange"
        status: pass
      - kind: unit
        ref: "src/pe/imports.zig#import descriptor table cut by the file end returns TruncatedImportDirectory"
        status: pass
      - kind: unit
        ref: "src/pe/imports.zig#a DLL name longer than 256 bytes returns NameTooLong"
        status: pass
    human_judgment: false
  - id: D6
    description: "A delay descriptor with the VA form is rejected with the stated inspect line and exit 1"
    requirement: INPUT-01
    verification:
      - kind: unit
        ref: "src/pe/imports.zig#a delay descriptor with Attributes bit 0 clear returns DelayVaFormUnsupported"
        status: pass
      - kind: unit
        ref: "src/inspect.zig#inspect rejects a VA-form delay descriptor with the stated line and exit 1"
        status: pass
    human_judgment: false
  - id: D7
    description: "No thunk, IAT or delay function-entry field is read by the import walks"
    requirement: INPUT-01
    verification:
      - kind: command
        ref: "! grep -nE 'FirstThunk|OriginalFirst|ModuleHandleRVA|ImportAddressTableRVA|ImportNameTableRVA|BoundImportAddressTableRVA' src/pe/imports.zig"
        status: pass
    human_judgment: false

metrics:
  duration: "not measured"
  completed: 2026-12-15
  started: "not recorded"
  ended: "not recorded"
  tasks: 3
  files: 4
actuals:
  tokens: 12073   # chars/4 over pe32.zig + imports.zig + inspect.zig (48293 chars); main.zig not counted
  tasks: 3
  commits: 3      # MEASURED: git rev-list --count 06c00fc..HEAD
plan_head_before: 06c00fc
plan_head_after: dc2710529ac34f9a7213a10d7fb9df04c250224d
status: complete
---

# Phase 1 Plan 03: Sections and import DLL listing Summary

**Section table, Watcom-safe RVA mapping and import/delay-load DLL names: `inspect` lists every imported DLL as system or required, and rejects malformed layouts with one line**

## Performance

- **Duration:** not measured
- **Tasks:** 3
- **Files:** 4 (1 created, 3 modified)

## Accomplishments

- `inspect` prints one `section=<name> vsize=<n> rva=0x<hex> offset=0x<hex>` line per section, in table order. A section with VirtualSize 0 prints `vsize=0 (using raw 0x<hex>)`.
- Import and delay-load directories are read for DLL names only. Each name prints as `import_dll=<name> kind=system|required`, and each required name also prints `required module: <name>`.
- The system list is the thirteen names in the plan, matched case-insensitively. Names that appear in both the import and delay lists print once.
- A delay descriptor with the VA form, or an import RVA outside every section, makes `inspect` exit 1 with the stated line.
- 54 tests pass under `zig build test`: 34 from earlier plans, 6 section/directory tests, 9 import tests (8 named plus `system_dlls` size), and 5 inspect output tests.

## Task Commits

1. **Task 1: Section table and data directories with the Watcom size rule** - `d372cba` (feat)
2. **Task 2: Import and delay-load DLL names, system list, dedup** - `7cca1ba` (feat)
3. **Task 3: Section and DLL lines in inspect output** - `dc27105` (feat)

**Plan metadata:** this SUMMARY is committed as a separate docs commit.

## Files Created/Modified

- `src/pe/pe32.zig` - `readLayout`, `Layout`, `SectionInfo`, `DataDirectory`, `effectiveSectionSize`, `rvaToOffset`, `directory`, the `build`/`Spec`/`Section` fixture builder and `importImage`
- `src/pe/imports.zig` (new) - `listDllNames`, `DllImport`, `Kind`, `isSystemDll`, `system_dlls`, `ImportError`, `reason`
- `src/inspect.zig` - runs layout and import reads before printing; `printSections`, `printDlls`; output and rejection tests
- `src/main.zig` - test block imports `pe/imports.zig`

## Decisions Made

- **Dedup order.** The import list is walked first, then the delay list. Dedup is case-insensitive and keeps the first occurrence.
- **4096-name cap.** The dedup scan is quadratic, so the cap bounds the work on crafted input. A real game lists about ten DLLs.
- **Clamp to 16 directories.** `NumberOfRvaAndSizes` above 16 reads 16 entries, as the Windows loader does. No test covers a value above 16.
- **Name fields only.** The walks read the import Name field and the delay Attributes and DllNameRVA fields. The thunk, IAT and delay-function fields are not read (Phase 2).
- **Layout before stdout.** `inspect` reads the layout and DLL names before it prints, so a rejection leaves stdout empty.

## Deviations from Plan

### Auto-fixed Issues

**1. [Rule 2 - Missing critical] Cap on distinct DLL names**
- **Found during:** Task 2
- **Issue:** The plan's dedup had no bound. Crafted input with many descriptors would make the quadratic dedup scan very slow.
- **Fix:** `max_dlls = 4096`; more names return `TooManyDlls` with the reason `more than 4096 imported DLL names`.
- **Files modified:** src/pe/imports.zig
- **Verification:** The walks are bounded by directory size and file length. The cap itself has no dedicated test.
- **Committed in:** 7cca1ba

**2. [Rule 2 - Missing critical] Empty DLL name**
- **Found during:** Task 2
- **Issue:** A zero first byte at a name RVA would print `import_dll= kind=required`.
- **Fix:** Returns `EmptyName`, reason `DLL name is empty`.
- **Files modified:** src/pe/imports.zig
- **Committed in:** 7cca1ba

### Plan-text differences (followed the code and the rules)

**3. Extra error values not named in the plan.** The plan named the errors for the import walks. The implementation adds `TruncatedHeader` and `TruncatedSections` for layout reads, plus `DelayRvaOutOfRange`, `TruncatedDelayDirectory` and `EmptyName`. Each has a one-line reason in `pe32.layoutReason` or `imports.reason`.

**4. `vsize` prints in decimal.** The plan wrote `vsize=<n>`. The implementation prints decimal (`vsize=1024`), and the zero case uses hex for the raw size.

**5. Fixture builder is a new function.** The plan said to extend the 01-01 fixture builder. `fixture()` is unchanged, so its existing callers and the 376-byte size test still hold. The new `build(gpa, Spec)` allocates and takes sections and directories, and `importImage` wraps it for the import tests.

**6. Extra test.** `system_dlls has the thirteen names D-07 starts from` is an addition, so the count is 54 rather than the plan's 52.

**7. TDD RED evidence differs by task.**
- Task 1: RED was compile errors (`undeclared identifier 'Section'`, `'SectionInfo'`, `'readLayout'` and others). Not assertion failures.
- Task 2: RED was compile errors (`undeclared identifier 'ImportError'`, `'Kind'`, `'isSystemDll'`).
- Task 3: RED was 5 assertion failures in the new inspect tests, before the implementation.

**8. Test helpers repeat.** `put32` and `putStr` are defined in both `imports.zig` and `inspect.zig`. They are small test-only helpers and were not moved to a shared file.

**Total deviations:** 2 auto-fixed (both Rule 2), 4 plan-text differences or additions.
**Impact on plan:** No scope creep. Phase 2 scope is unchanged: no thunks, IAT entries or relocations were read.

## Issues Encountered

- None blocking. Zig 0.17 did not compile the `[_]T{v} ** n` array-repeat form in the test helpers, so the code uses `@memset` on an `undefined` array instead.

## Verification

Final `zig build test --summary all` after Task 3: **54/54 tests passed** (cached on the last run; the source has not changed since the run that passed).

```
$ zig build test --summary all            -> 54/54 tests passed, exit 0
$ zig build && ./zig-out/bin/pe-recomp inspect /usr/bin/ls
                                          -> inspect: /usr/bin/ls: rejected: not a PE file: missing MZ signature, exit 1
$ ! grep -n "@ptrCast" src/pe/pe32.zig    -> no match, pass
$ ! grep -nE "FirstThunk|OriginalFirst|ModuleHandleRVA|ImportAddressTableRVA|ImportNameTableRVA|BoundImportAddressTableRVA" src/pe/imports.zig
                                          -> no match, pass
$ git rev-list --count 06c00fc..HEAD     -> 3
```

No real game folder was tested. Every automated check uses a PE image built in memory, so no game bytes are in the repo.

## Known Stubs

None.

## Threat Flags

None beyond the plan's register. The new reads (section table, data directories, import and delay walks) are bounded and tested under T-01-06 and T-01-07.

## Self-Check: PASSED

- Files exist: `src/pe/pe32.zig`, `src/pe/imports.zig`, `src/inspect.zig`, `src/main.zig`
- Commits exist as ancestors of HEAD: `d372cba`, `7cca1ba`, `dc27105`
- `.planning/config.json` was not committed (still unstaged)
- STATE.md and ROADMAP.md were not updated, per the executor instructions

## Next Phase Readiness

- **Phase note:** Phase 1 lists delay-load DLL names (D-07). Phase 2 owns their thunks and IAT entries (ROADMAP Phase 2 success criterion 1).
- Plan 01-04 wires `--config` into `inspect`. Its `runWith` now reads the layout and DLL names before printing, so a config step can follow that order.
- `REQUIREMENTS.md` was not edited. INPUT-01 is listed under `requirements-completed` here; the orchestrator should mark it in REQUIREMENTS.md.
- No blockers.

---
*Phase: 01-toolkit-skeleton-and-game-input*
*Completed: 2026-12-15*
