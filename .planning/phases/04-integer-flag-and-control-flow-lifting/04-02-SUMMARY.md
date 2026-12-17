---
phase: 04-integer-flag-and-control-flow-lifting
plan: 02
subsystem: lift
tags: [rebase, highlow, relocation, pe32, manifest, config, image-base, lift-cli]

# Dependency graph
requires:
  - phase: 04-integer-flag-and-control-flow-lifting
    provides: "lift --function tracer (plan 01): recomp32 profile, atomic .ll writer, native oracle and corpus"
  - phase: 03-function-discovery
    provides: "PE32 layout (readLayout, rvaToOffset, sectionForRva, effectiveSectionSize), .reloc walker (relocs.walkBlocks, highlowSites)"
provides:
  - "src/pe/rebase.zig: rebaseOpts applies every HIGHLOW fixup to a copy, patches ImageBase, refuses each unsafe case with a named error"
  - "[image] base config key, validated; baseProblem shared with --base"
  - "src/lift/manifest.zig: deterministic key=value writer and 0x%08x hex"
  - "lift --base, --config; default base 0x10000000; image.exe and manifest.txt written next to the .ll"
affects: [04-03 (flag publication), 04-08 (shifted-base test uses rebaseOpts skip_site and --base 0x20000000), Phase 6 (thotd integration must set [image] base = 0x00400000)]

# Actuals (chars/4 over the realized diff, 9771263..HEAD)
actuals:
  tokens: 13864
  tasks: 2
  commits: 2

# Tech tracking
tech-stack:
  added: []
  patterns:
    - "Rebase a copy, then re-read its layout; every later step sees only the copy (Pitfall 8)"
    - "Named refusal per unsafe condition; no silent skip of a fixup"
    - "Emit VA = linked VA + delta; the file name and the manifest use the emitted VA"
    - "Output order: image.exe, then sub_<VA>.ll, then manifest.txt, each by temporary name and rename"

key-files:
  created:
    - src/pe/rebase.zig
    - src/lift/manifest.zig
  modified:
    - src/config/config.zig
    - src/lift.zig
    - src/lift/corpus.zig
    - src/main.zig

key-decisions:
  - "Default base 0x10000000 when neither --base nor [image] base is given; --base wins over config, config wins over the default"
  - "A base of zero or one not 64 KB aligned is refused: exit 2 with the flag named on the CLI, a named config error at image.base in config"
  - "image.exe is written only when delta is nonzero; a same-base lift writes no image and manifest image_written=0"
  - "Manifest linked_image_base is the chosen base (the base the code is linked for); original_image_base is the input file's ImageBase"
  - "The digest input_sha256 is over the input bytes as read, before the rebase"
  - "Negative-control hook is Options.skip_site on rebaseOpts (test-only); production callers never set it"

patterns-established:
  - "Rebase refusals: ZeroBase, NotAligned, ImageTooLarge, InvalidImage, UnsupportedRelocType, NoRelocDirectory, NotFileBacked, SiteStraddlesSection, SiteOutsideFile (plus BlockInvalid and OutOfMemory from relocs.zig)"
  - "Manifest key order is fixed by the caller; the writer never reads a clock, environment or path"

patterns-required-by-later-plans:
  - "Plan 08's shifted-base test: lift the same function at --base 0x10000000 and 0x20000000 and compare; use rebaseOpts with skip_site for the negative control"
  - "thotd integration: set [image] base = 0x00400000 in the game config so the recomp32 host loads the image at its own base (delta 0)"

requirements-completed: [RT-01, LIFT-01]

# Coverage (#1602)
coverage:
  - id: D1
    description: "Build-time rebase applies each HIGHLOW fixup to a copy, patches ImageBase to the chosen base, and refuses every unsafe case by name"
    requirement: "RT-01"
    verification:
      - kind: unit
        ref: "src/pe/rebase.zig: rebase (a) HIGHLOW site gains delta and ImageBase is patched"
        status: pass
      - kind: unit
        ref: "src/pe/rebase.zig: rebase (b) delta 0 returns identical bytes"
        status: pass
      - kind: unit
        ref: "src/pe/rebase.zig: rebase (c) seven refusal tests (ZeroBase, NotAligned, ImageTooLarge, UnsupportedRelocType, NoRelocDirectory, SiteStraddlesSection, SiteOutsideFile)"
        status: pass
      - kind: unit
        ref: "src/pe/rebase.zig: rebase (e) zero-fill site is refused with NotFileBacked"
        status: pass
    human_judgment: false
  - id: D2
    description: "Negative control: skipping one site changes exactly that site's bytes and lowers highlow_applied by one"
    requirement: "RT-01"
    verification:
      - kind: unit
        ref: "src/pe/rebase.zig: rebase (d) negative control skips exactly one site and changes only that site's bytes"
        status: pass
    human_judgment: false
  - id: D3
    description: "lift defaults to base 0x10000000, honours --base and config [image] base (--base wins), and emits at VA + delta with the relocated immediate moved"
    requirement: "RT-01"
    verification:
      - kind: integration
        ref: "src/lift.zig: lift default base 0x10000000: rebases the image, moves the lifted immediate, writes image.exe and manifest"
        status: pass
      - kind: integration
        ref: "src/lift.zig: lift config [image] base 0x20000000 is used when --base is absent"
        status: pass
      - kind: integration
        ref: "src/lift.zig: lift --base wins over config [image] base"
        status: pass
    human_judgment: false
  - id: D4
    description: "manifest.txt has fixed key order, records both bases, delta, highlow_applied and the input digest, and is byte-identical across runs"
    requirement: "RT-01"
    verification:
      - kind: integration
        ref: "src/lift.zig: lift default base 0x10000000 (exact manifest text and second-run byte equality)"
        status: pass
      - kind: unit
        ref: "src/lift/manifest.zig: manifest writes its fields in the given order with a trailing newline"
        status: pass
    human_judgment: false
  - id: D5
    description: "Bad --base and bad [image] base are refused with a named reason; unknown [image] keys name the key"
    requirement: "RT-01"
    verification:
      - kind: integration
        ref: "src/lift.zig: lift --base rejects zero and an unaligned base with exit 2, naming the flag"
        status: pass
      - kind: integration
        ref: "src/lift.zig: lift config with an unknown key in [image] exits 1 and names the key, writing nothing"
        status: pass
      - kind: unit
        ref: "src/config/config.zig: four [image] base tests (unknown key, unaligned, zero, above u32)"
        status: pass
    human_judgment: false
  - id: D6
    description: "Plan 01's tracer and refusal tests still pass at the explicit linked base; the corpus still agrees with the native oracle"
    requirement: "LIFT-01"
    verification:
      - kind: integration
        ref: "src/lift.zig: lift tracer (--base 0x00400000); src/lift.zig: lift refuses an instruction outside the tracer shapes"
        status: pass
      - kind: integration
        ref: "src/lift/corpus.zig: lift corpus: mov_eax_imm32 matches native oracle (264 vectors)"
        status: pass
    human_judgment: false

# Metrics
duration: unknown (no start time was recorded for this executor run)
completed: 2026-12-17
commits: 2
plan_head_before: 9771263
plan_head_after: b77664cf20ac40b7551c2ec26b8030bb135964b3
status: complete
---

# Phase 4 Plan 02: Build-time rebase (RT-01) wired into `lift`

**`lift` rebases a copy of the game image by applying every HIGHLOW fixup, patches ImageBase to the chosen base (default 0x10000000), emits the function at its rebased VA with the relocated immediates moved, and records both bases and the input digest in a deterministic manifest.**

## Performance

- **Tasks:** 2 of 2 complete
- **Task commits:** 2 (`c6baaae`, `b77664c`)
- **Duration:** not measured

## Accomplishments

- `src/pe/rebase.zig`: `rebaseOpts` copies the bytes, applies `delta` to each HIGHLOW site (in sorted order, through `pe32.rvaToOffset`), patches OptionalHeader.ImageBase at `e_lfanew + 24 + 28`, and returns the copy with `delta`, `original_base`, `linked_base` and `highlow_applied`. The input is never modified.
- Named refusals (each returns one error value and one fixed sentence from `reason`):

  | Error | Condition |
  |-------|-----------|
  | `ZeroBase` | new base is 0 |
  | `NotAligned` | new base low 16 bits not zero |
  | `ImageTooLarge` | new base + SizeOfImage above 2^32 (SizeOfImage = max section end, page-rounded) |
  | `InvalidImage` | the copy's header cannot be read back for the ImageBase patch |
  | `UnsupportedRelocType` | a non-HIGHLOW relocation type (for example DIR64) is present and delta is nonzero |
  | `NoRelocDirectory` | no base relocation directory and delta is nonzero |
  | `NotFileBacked` | a HIGHLOW site in a section with no file bytes, or outside every section |
  | `SiteStraddlesSection` | a site's 4 bytes run past the section's effective size or its file-backed bytes |
  | `SiteOutsideFile` | a site's file offset plus 4 runs past the end of the bytes |
  | `BlockInvalid`, `OutOfMemory` | passed through from `relocs.zig` |

- `[image] base` config key: an integer, cast to u32 (overflow refused), zero and unaligned values refused, unknown keys in `[image]` named as `image.<key>`.
- `src/lift/manifest.zig`: writes the caller's ordered `key=value` lines; `hex32` prints `0x` plus eight lower-case digits. No clock, no environment, no path.
- `lift` (`src/lift.zig`): `--base <hexVA>` and `--config <file>` replace the reserved exit-3 handler. Base precedence: `--base`, then config `[image] base`, then `0x10000000`. The rebased copy is re-read with `identify` and `readLayout`, and emission uses only that copy. Outputs go through temporary names and renames, in this order: `image.exe` (only when delta is nonzero), `sub_<emitted VA>.ll`, `manifest.txt`.
- The tracer and refusal tests now pass `--base 0x00400000` explicitly, so they stay at delta 0 and keep their `sub_00401000.ll` assertions. The corpus runner still calls the emitter on the fixture at its own base (delta 0); only a comment was added.

## Task Commits

1. **Task 1: rebase core with named refusals and negative control** - `c6baaae` (feat)
2. **Task 2: `[image] base`, manifest writer, and `lift` wired to the rebased copy** - `b77664c` (feat)

## Files Created/Modified

- `src/pe/rebase.zig` (created) - rebase core, `Options.skip_site` (test-only hook), `reason`, 11 tests in groups (a) to (e)
- `src/lift/manifest.zig` (created) - manifest writer and `hex32`, 2 tests
- `src/lift.zig` - `--base`, `--config`, rebase wiring, emitted VA, `writeAtomic`, `writeManifest`, `buildRelocPe` fixture, 9 tests (tracer and refusal updated)
- `src/config/config.zig` - `image_base` field, `[image]` table, `baseProblem`, 6 tests
- `src/lift/corpus.zig` - comment only
- `src/main.zig` - test imports for `pe/rebase.zig` and `lift/manifest.zig`

## Decisions Made

- **Default base 0x10000000** applies when neither `--base` nor `[image] base` is given. The thotd integration (Phase 6) must set `[image] base = 0x00400000` so the recomp32 host loads the image at its linked base (delta 0).
- **Terminology.** The plan uses "linked VA" for the VA the user passes to `--function`, which is the input file's VA. The manifest's `linked_image_base` is the chosen base (the base the code is linked for). The two uses are different, and this SUMMARY and the manifest follow the plan's test expectations (`linked_image_base=0x10000000` at the default base).
- **Digest over the input as read.** `input_sha256` is over the file bytes before any rebase, so it identifies the input regardless of base.
- **Refusal exit codes.** A bad `--base` exits 2 (usage, flag named). A bad `[image] base` in config, or any config error, exits 1 (file, key and reason). A rebase refusal exits 1 with `lift: <path>: rebase refused: <reason>` and writes nothing.

## Deviations from Plan

**Total deviations:** 3 auto-fixed (Rule 1: plan errors corrected), 2 test-authoring fixes, plus the interpretation notes above. **Impact:** none on the production behaviour the plan specifies; the plan's expected filenames and one count were wrong.

### Auto-fixed Issues

**1. [Rule 1 - Bug] Plan's expected output filenames did not match its own arithmetic**
- **Found during:** Task 2 test design
- **Issue:** The plan says the default-base test writes `sub_10401000.ll` and the config test writes `sub_20401000.ll`. With the stated delta (`0x0FC00000` for base `0x10000000`, and `0x1FC00000` for base `0x20000000`), the emitted VA of `0x00401000` is `0x00401000 + delta`, which gives `0x10001000` and `0x20001000`. The plan's own rule ("emitted at linked VA plus delta; the file name uses the emitted VA") gives the second form.
- **Fix:** Followed the rule. Tests assert `sub_10001000.ll` and `sub_20001000.ll`. The manifest's `function` field reads `0x00401000->0x10001000`.
- **Files modified:** `src/lift.zig` (tests)
- **Verification:** `lift default base 0x10000000` and `lift config [image] base 0x20000000` pass.
- **Commit:** `b77664c`

**2. [Rule 1 - Bug] Plan's delta spelling in prose used upper-case hex; the format is `%08x`**
- **Found during:** Task 2
- **Issue:** The plan writes `delta=0x0FC00000` in prose but specifies `delta=0x%08x` as the format, which prints lower-case.
- **Fix:** The manifest prints `delta=0x0fc00000`, as the format requires. The manifest test asserts the lower-case form.
- **Commit:** `b77664c`

**3. [Rule 1 - Bug] Plan's "sub_..." acceptance for the tracer fixture depended on a fixture with a relocation directory**
- **Found during:** Task 2 test design
- **Issue:** `buildTextPe` has no `.reloc` directory, so the default base would be refused by `NoRelocDirectory` (correctly). The plan's default-base test needs a fixture that can be rebased.
- **Fix:** Added `buildRelocPe`: the same `.text` plus a `.reloc` section with one HIGHLOW site on the `mov` immediate. The test checks that the lifted immediate moves to `0x10001000`, which is the stronger form of the plan's shifted-address requirement. The tracer and refusal tests keep `buildTextPe` and pass `--base 0x00400000`.
- **Commit:** `b77664c`

### Test-authoring fixes (not behaviour changes)

- `[_]T{x} ** N` and `[_]u8{0} ** N` do not compile in this Zig version (`binary operator '*' has whitespace on one side`). Replaced with `@memset` and `@splat(0)`, as `relocs.zig` and `pe32.zig` already do.
- `reloc_ptr + block.len` mixed `u32` and `usize`; cast to `usize`.
- The ImageTooLarge fixture's SizeOfImage was too small: `0xFFFF0000 + 0x8000` is below 4 GB. Used a hand-built layout with a 0x20000-byte section (the size check runs before any byte is read).
- `realPathFileAlloc` returns `[:0]u8`; storing the paths as `[]u8` made `gpa.free` see a length mismatch (panic). The helper struct keeps `[:0]u8`.

### Plan wording that does not hold as written

- **Plan (d), negative control: "exactly the 4 bytes of the first site differ".** Any valid base change is a multiple of 64 KB, so the low 16 bits of a rebased word never change. For site 0, only its two high bytes differ. The test asserts that every differing byte lies inside the site's four bytes and that there are exactly two of them.
- **Plan (c): "SiteOutsideFile" from a readLayout-validated image.** `readLayout` already refuses sections that run past the file, so this refusal cannot be reached from a validated image. The test uses a hand-built layout that claims a section past the bytes. The check is kept as a defence.

## Acceptance results (run in this session)

**Task 1**

```
$ zig build test --cache-dir <scratchpad>/cache-t1b         -> exit 0
$ <test binary>                                              -> 224 passed; 8 skipped; 0 failed.
rebase (a) .. (e): 11 tests, all OK (listed in the final run below)
$ grep -c 'pub fn rebaseOpts' src/pe/rebase.zig              -> 1
$ grep -c 'skip_site' src/pe/rebase.zig                      -> 3   (>= 2)
$ grep -c '_ = @import("pe/rebase.zig");' src/main.zig      -> 1
```

**Task 2**

```
$ zig build && ./zig-out/bin/pe-recomp lift x.exe --function 0x00401000 --base 0x0
lift: --base 0x00000000: base must not be zero; usage: pe-recomp lift ...     -> exit 2
$ ./zig-out/bin/pe-recomp lift x.exe --function 0x00401000 --base 0x10001000
lift: --base 0x10001000: base must be 64 KB aligned (low 16 bits zero); usage: ... -> exit 2
$ grep -c '"image"' src/config/config.zig                    -> 1   (HEAD 0, expect >= 1)
$ grep -c 'image_base' src/config/config.zig                 -> 5   (HEAD 0, expect >= 1)
$ test -f src/lift/manifest.zig                              -> present
```

Manifest key order checked by exact text equality (`lift default base 0x10000000`):

```
manifest_version=1
tool=pe-recomp
zig=0.17.1
input_sha256=<64 hex>
profile=recomp32
original_image_base=0x00400000
linked_image_base=0x10000000
delta=0x0fc00000
highlow_applied=1
function=0x00401000->0x10001000
output=sub_10001000.ll
image_written=1
```

Two runs with identical input and options: `sub_10001000.ll` and `manifest.txt` are byte-identical (asserted in the same test).

**Full suite (final tree, fresh `--cache-dir`)**

```
$ zig build test --cache-dir <scratchpad>/cache-final-1797512089   -> exit 0
lift corpus: zig 0.17.1
lift corpus: 264 vectors, harness and native oracle agree
$ <test binary>
239 passed; 8 skipped; 0 failed.
```

The 8 skipped tests are the existing game-gated tests (`PE_RECOMP_GAME` unset, no `-Dgame`). `zig build test` prints `failed command:` lines after the corpus and Zydis-divergence tests' stderr. The exit code is 0, as in the 04-01 baseline.

**Tracked-artifact check**

```
$ git ls-files | grep -E '\.(exe|ll)$'    -> (none)
$ git status --short
 M ...  (none left after the two commits; .planning/state.json is pre-existing and untracked, not committed)
```

## Known Stubs

None. The rebase and manifest are complete for the plan's scope.

## Open Issues (not fixed here)

1. **Diagnostics use the emitted VA.** A refusal for a function at the default base prints the rebased VA. For example, an unsupported `nop` at input `0x00401005` is reported as `0x10001005`, which is confusing for a user who typed `0x00401005`. The plan does not specify the message, so this was left as is. A follow-up can map the VA back to the input coordinates for messages.
2. **`relocs.walkBlocks` reports OutOfMemory for a relocation directory whose RVA is not file-backed.** This is pre-existing code in `src/pe/relocs.zig`, outside this plan's file list. Rebase passes the error through, so the reason text reads "out of memory". It should be a named error in `relocs.zig`.
3. **`--function` and manifest terminology.** See the note under Decisions. A later plan or the README should use one term for each.
4. **Shifted-base run (plan 08)** is not done here. The hook it needs (`rebaseOpts` with `skip_site`) and the `--base` flag are in place.

## Threat Flags

None beyond the plan's threat model. The image and manifest are written only under the output directory (containment check from plan 01 unchanged). The manifest carries only digests and numbers, no paths.

## Self-Check: PASSED

- Created files exist: `src/pe/rebase.zig`, `src/lift/manifest.zig` (checked with `[ -f ]`).
- Modified files exist: `src/lift.zig`, `src/config/config.zig`, `src/lift/corpus.zig`, `src/main.zig`.
- Commits are ancestors of HEAD: `c6baaae` and `b77664c` (checked with `git merge-base --is-ancestor`).
- Full suite green on a fresh cache: `zig build test` exit 0; 239 passed, 0 failed.
