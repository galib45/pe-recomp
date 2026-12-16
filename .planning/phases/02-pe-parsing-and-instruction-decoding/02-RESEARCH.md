# Phase 2: PE parsing and instruction decoding - Research

**Researched:** 2026-12-16
**Domain:** 32-bit PE inspection (Watcom-linked), x86 instruction decoding (Zydis + Capstone oracle), packer/DRM detection, Zig 0.17.1 C interop
**Confidence:** HIGH for the decoder build and API; MEDIUM for the protection threshold and histogram grouping; LOW for delay-load parsing (no real sample on this machine)

<user_constraints>
## User Constraints (from CONTEXT.md)

### Locked Decisions

- **D-01:** Instruction decoding uses Zydis 4.1.1 with Zycore 1.5.0, vendored as C source and built with `zig cc`. Capstone 5.0.9 is a test-only oracle: it is never linked into the tool. The first plan task is a Zydis spike that decodes one real function of thotd in 32-bit mode. — **Reversibility:** costly — the lifter's operand model is built on Zydis.
- **D-02:** `disasm <hexVA> --len <bytes>` decodes exactly that many bytes starting at the address and prints each instruction with its address, raw bytes and text. The address and length are supplied by the user. — **Reversibility:** reversible.
- **D-03:** If the decoder hits bytes it cannot decode, the command prints the address and raw bytes as an error and exits non-zero. Nothing is skipped silently. Discovery of function boundaries is not part of this phase.
- **D-04:** Detection uses three signals: known packer and DRM section names, a byte-signature list for known packers and DRM products, and per-section entropy. The entropy threshold is set high and checked against thotd's code section, which currently scores 6.5, so ordinary code does not trigger it. The entry-point location is **not** used as a signal, because Watcom places the entry point in its code section (`BEGTEXT`).
- **D-05:** When a protection is detected, the tool prints a warning that names it and refuses to lift. `inspect` still lists the sections, and `disasm` refuses to decode a flagged file. — **Reversibility:** reversible.
- **D-06:** `inspect --histogram` prints counts per instruction group (x87, SSE, SSE2, integer, control flow, other) and the top mnemonics inside each group.
- **D-07:** `inspect` prints import names grouped by DLL, the total relocation count, and relocation counts per section. It does not print IAT slot addresses or individual relocation sites. Delay-load DLL names are already listed from Phase 1.

### the agent's Discretion

- Exit codes for the new commands, provided they follow Phase 1's convention (1 for rejected input, 2 for usage, 3 for not implemented).
- The byte-signature list: start from pcrecomp's `analyze_sections.py` list, drop any entry that matches common code, and record which entries were dropped and why.
- Self-modifying code: a section that is both writable and executable produces a warning. Lifting such a file is refused unless the config lists the section. The config key is added here, and no other changes to the config format.

### Deferred Ideas (OUT OF SCOPE)

- **Function discovery** (start and end addresses without user input) — Phase 3. Starts come from entry points, exports, config seeds, CALL targets and data pointers. Prologue matching is not used: thotd has zero `push ebp; mov ebp, esp` sequences.
- **Unpacking packed or DRM-protected files** — not in this toolkit; game projects own it, per the Phase 2 scope discussion.
- **Ghidra or IDA code maps** — optional, as established; not a dependency.

</user_constraints>

<phase_requirements>
## Phase Requirements

| ID | Description | Research Support |
|----|-------------|------------------|
| PE-01 | Parse PE headers, sections, import table (incl. delay imports) and relocations | Watcom facts measured on six game PE32 files (below): all sections have VirtualSize 0; `.bss` has no file bytes; 50,632 HIGHLOW sites in thotd split 28,902 / 21,730 by section; ordinal thunks present; no delay table in any sample. Phase 1 layout code reused. |
| PE-02 | Detect packed or DRM-protected executables and stop with a clear message | Signature review (measured against 1,500 ordinary binaries and the six game PE32 files), entropy measurements for executable sections, W+X check. Recommended keep/drop list below. |
| DEC-01 | Decode 32-bit x86 including x87 and SSE using Zydis | Zydis 4.1.1 + Zycore v1.5.2 built with `zig cc` and linked; 32-bit decode, x87/SSE ISA sets, implicit operands, undecodable status all verified by running a probe. |
</phase_requirements>

## Summary

Phase 2 adds four things to the Phase 1 CLI: a fuller PE picture for `inspect`, protection detection that stops the tool, a `disasm` command, and an instruction histogram. The decoder question is settled by experiment, not by reading. Zydis 4.1.1 (with Zycore v1.5.2, the exact commit the Zydis 4.1.1 wrap file pins) compiles from its tagged C sources with `zig cc` on this machine and decodes 32-bit x87, SSE, integer, control-flow and undecodable bytes correctly. Capstone 5.0.9 builds the same way and agrees with Zydis on decodability and instruction length for every case in the 17-case probe, and on all 6,108 instructions of `gamebios.dll`'s code section. The first real disagreement between the two decoders is an encoding (`8E /r` with reg = CS) inside a data table in thotd, so the oracle test must use known code ranges, not a linear sweep across data.

Measurements on the game files change three things in the locked decisions. First, the 6.5 entropy figure in D-04 is the first-64 KiB value from pcrecomp; the whole-section value for thotd's code is 6.08 and the worst 4 KiB window is 6.74, while data sections reach 7.40, so the entropy check must look only at executable sections. Second, Watcom sets VirtualSize to 0 everywhere and gives `.bss` a nonzero SizeOfRawData with PointerToRawData 0. The current `rvaToOffset` in `src/pe/pe32.zig` maps those RVAs into the file header, and `inspect` already prints `offset=0x0` for `.bss`. Third, the CONTEXT example `disasm 0x00401000` lands at RVA 0x1000, which is outside every thotd section (`BEGTEXT` starts at RVA 0x10000), so the example needs the image base and a real address.

Two locked-text discrepancies need the user's confirmation: D-01 says Zycore 1.5.0, but the Zydis 4.1.1 release pins 1.5.2 and that is what was built and tested here; and the Phase 1 checkpoint summary records "10 import DLLs (9 system)" for thotd, while the current binary prints 11 (10 system plus `gamebios.dll`), which is what a direct scan of the import directory gives.

**Primary recommendation:** Vendor Zydis 4.1.1 and Zycore v1.5.2 (decoder sources only, encoder excluded) into the product module; vendor Capstone 5.0.9's core and X86 sources into a test-only module; make `rvaToOffset` return nothing for sections with no file bytes; flag a section as protected on exact section-name match or on whole-section entropy ≥ 7.2 in an executable section; drop four of the nineteen pcrecomp byte signatures and demote the rest to hints; group the histogram by Zydis ISA set for x87/SSE and by category for control flow.

## Architectural Responsibility Map

| Capability | Primary Tier | Secondary Tier | Rationale |
|------------|-------------|----------------|-----------|
| PE header, section, directory, import and relocation reads | Toolkit core (`src/pe/`) | — | Already owned by Phase 1 readers; Phase 2 extends them with bounds-checked reads. |
| Protection and self-modifying-code checks | Toolkit core (`src/pe/`) | Config (`src/config/`, one new key for W+X allow-list) | Runs before any decode or lift, so `inspect` and `disasm` share one verdict (D-05). |
| x86 decoding and formatting | Toolkit core (`src/x86/`, new) | — | Zydis is C linked into the product; the lifter in Phase 4 depends on the same operand model. |
| VA → RVA → file-offset mapping, zero-fill rule | Toolkit core (`src/pe/`) | — | One mapping used by `disasm`, histogram and the import walker. |
| CLI commands (`inspect --histogram`, `disasm`) | CLI (`src/main.zig`, `src/inspect.zig`) | — | Thin: parse arguments, call the core, print, set exit code. |
| Oracle comparison with Capstone | Test harness only (`build.zig` test module) | — | Capstone must never reach the product module (SC4, D-01). |

## Standard Stack

### Core

| Library | Version | Purpose | Why Standard |
|---------|---------|---------|--------------|
| Zydis | v4.1.1 (tag), tarball SHA-256 `45c6d4d499a1cc80780f7834747c637509777c01dca1e98c5e7c0bfaccdb1514` | 32-bit x86 decoding and Intel-syntax formatting | Locked by D-01. Compiled and run here with `zig cc` (Zig 0.17.1). [VERIFIED: fetched GitHub tag tarball, compiled and ran probe] |
| Zycore (zycore-c) | v1.5.2 (commit `0b2432ced0884fd152b471d97ecf0258ff4d859f`), tarball SHA-256 `943f91eb9ab2a8cc01ab9f8b785e769a273502071e0ee8011cdfcaad93947cec` | Zydis's runtime (strings, allocator, vector, status) | Pinned by Zydis 4.1.1's `dependencies/zycore.wrap` (`source_hash = 943f91eb…`, matches the downloaded tarball). Differs from D-01's "1.5.0": see Open Questions. [VERIFIED: wrap file read, hash recomputed] |
| Zig | 0.17.1 (`/usr/bin/zig`) | Tool build and C compilation | Phase 1 toolchain. [VERIFIED: `zig version` on this machine] |

### Supporting

| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| Capstone | 5.0.9 (tag), tarball SHA-256 `0619da31af08152600af95c481527ef6d756c0a8404fca7544a4fdf6dfc2c0f9` | Oracle: second decoder for SC4 | Test build only; never linked into `pe-recomp`. Do not use 6.0.0-Alpha. [VERIFIED: fetched tarball, compiled with `zig cc`, ran comparison] |

### Alternatives Considered

| Instead of | Could Use | Tradeoff |
|------------|-----------|----------|
| Zydis | Capstone as the product decoder | Capstone's detail API is aimed at analysis; keep it as the oracle (D-01). |
| `zig translate-c` output for the Zydis header | Hand-written `extern` declarations | Hand-written structs must match Zydis layout; a C `sizeof` check would guard them. Translate-c is faster to start and was verified to work after one workaround (see Zig interop). |
| Zig `@cImport` | — | **Not available:** `@cImport` is an invalid builtin in Zig 0.17.1. [VERIFIED: compile error from `zig build-exe`] |

**Installation (vendoring, no network needed at build time):**

```bash
# Zydis 4.1.1 decoder + formatter sources (exclude Encoder*.c; see Build recipe)
third_party/zydis/include/Zydis/**   # from zydis-4.1.1/include
third_party/zydis/src/*.c            # 16 files: all src/*.c except Encoder.c and EncoderData.c
third_party/zydis/src/Generated/*.inc
# Zycore v1.5.2 (needed by Zydis)
third_party/zycore/include/Zycore/**  # from zycore-c-1.5.2/include
third_party/zycore/src/*.c            # 8 top-level .c files; src/API/ is not needed
# Capstone 5.0.9 (test-only)
third_party/capstone/include/capstone/
third_party/capstone/*.c              # 7 core files
third_party/capstone/arch/X86/*.c, *.h, *.inc
```

Copy each library's LICENSE next to its tree. Zydis, Zycore: MIT (`LICENSE` in tarball, "The MIT License (MIT) Copyright (c) 2014-2024 Florian Bernd" and "2018-2024"). Capstone: BSD-style license text in `LICENSE.TXT`. [VERIFIED: license text read]

**Version verification:** Tags and commits verified this session through the GitHub API (`repos/zyantific/zycore-c/tags` lists `v1.5.2` at `0b2432ced0`) and the tarball hashes above.

## Package Legitimacy Audit

> The gate was not run through `gsd_run query package-legitimacy check`: that gate checks npm, PyPI and crates registry names, and none of these three libraries is published to a registry. Their provenance is the upstream GitHub tag tarball, verified by SHA-256 against the Zydis wrap file (Zycore) and recorded above (Zydis, Capstone).

| Package | Registry | Age | Downloads | Source Repo | Verdict | Disposition |
|---------|----------|-----|-----------|-------------|---------|-------------|
| Zydis | none (GitHub tag) | tagged v4.1.1, 2025-02-16 (STACK.md) | n/a | github.com/zyantific/zydis | OK (upstream tag, hash recorded) | Approved to vendor |
| Zycore (zycore-c) | none (GitHub tag) | v1.5.2 | n/a | github.com/zyantific/zycore-c | OK (hash matches Zydis wrap file) | Approved to vendor |
| Capstone | none (GitHub tag) | 5.0.9 tag | n/a | github.com/capstone-engine/capstone | OK (upstream tag, hash recorded) | Approved, test-only |

**Packages removed due to SLOP verdict:** none
**Packages flagged as suspicious:** none

## Architecture Patterns

### System Architecture Diagram

```
pe-recomp inspect <exe> [--config f] [--histogram]
pe-recomp disasm  <hexVA> --len N <exe>
          |
          v
  read file (read-only)  --->  identify PE32 (Phase 1, Diag pattern)
          |
          v
  readLayout: headers, sections, data dirs   (+ image_base, entry_rva: new)
          |
          +--> protection check  -- strong signal? --> warn + refuse lift/disasm (exit 1)
          |      - section name exact match
          |      - exec section whole-section entropy >= 7.2
          |      - weak byte hints (report only)
          |      - W+X section: warning; lift refused unless config allows
          |
          +--> imports walk (import + delay names)  (Phase 1)
          +--> reloc walk: count HIGHLOW per section (new)
          |
          v
  VA -> RVA (subtract image_base) -> section -> file offset
          |   (no file bytes -> refuse: "no file bytes in section")
          v
  disasm: Zydis decode loop, exact N bytes, stop with address on undecodable
  histogram: Zydis linear sweep of the code section, group + top mnemonics
          |
          v
  stdout: sections/imports/relocs lines (Phase 1 format) | disasm lines | histogram
  Capstone (test module only): compares (addr, length, decodability) against Zydis
```

### Recommended Project Structure

```
third_party/
├── zydis/        # include/, src/ (16 .c), src/Generated/, LICENSE
├── zycore/       # include/, src/ (8 .c), LICENSE
└── capstone/     # include/, *.c (7), arch/X86/ (7 .c + .h + .inc), LICENSE.TXT   [test only]
src/
├── x86/
│   ├── zydis.zig     # binding: translate-c output + one wrapper (see Zig interop)
│   ├── decode.zig    # decode loop, group classifier, formatter
│   └── histogram.zig
├── pe/
│   ├── pe32.zig      # + image_base, entry_rva, uninitialized-section rule
│   ├── imports.zig   # Phase 1; add ordinal flag handling for Phase 6
│   └── protect.zig   # protection checks and verdict
└── inspect.zig, disasm.zig (new CLI handler), main.zig
test/
└── oracle_capstone.zig   # test-only module; links capstone objects
```

### Pattern 1: Decode loop with exact length and loud failure (D-02, D-03)

**What:** Decode from a file offset with a bounded slice; print each instruction; on the first undecodable byte print the VA, raw bytes and status name and exit non-zero.
**When to use:** `disasm` only. The histogram uses its own sweep (Pattern 3) and records undecodable bytes instead of stopping.
**Example:** see Code Examples (C probe, verified).

### Pattern 2: Zero-fill-aware RVA mapping

**What:** A section with `PointerToRawData == 0` (or the uninitialized-data flag) has no file bytes. Mapping an RVA into it must return "no file bytes", not an offset.
**Current code** (`src/pe/pe32.zig`, `rvaToOffset`, read this session):

```zig
pub fn rvaToOffset(sections: []const SectionInfo, rva: u32) ?u32 {
    for (sections) |s| {
        if (rva < s.virtual_address) continue;
        const delta = rva - s.virtual_address;
        if (delta >= effectiveSectionSize(s)) continue;
        const off = @as(u64, s.pointer_to_raw_data) + delta;
```

For thotd's `.bss` (`pointer_to_raw_data` 0, `size_of_raw_data` 7,459,840) this returns offset `delta`, which is inside the file header. Phase 1's `inspect` output shows the same defect: `section=.bss vsize=0 (using raw 0x71d400) rva=0x870000 offset=0x0`. Fix: return a distinct result (or null) when `pointer_to_raw_data == 0`; the same rule applies when the section has `IMAGE_SCN_CNT_UNINITIALIZED_DATA` set.

### Pattern 3: Histogram grouping by ISA set, not category

**What:** x87 and SSE families are keyed by `meta.isa_set`; control flow by `meta.category`; everything else falls to integer or other by ISA set.
**Why:** Category alone misclassifies SSE2 logic ops. Verified: `pxor xmm0, xmm0` has category `LOGICAL` and ISA `SSE2`; `movss` has category `DATAXFER` and ISA `SSE`.
**Example:** see Code Examples (verified).

### Anti-Patterns to Avoid

- **Linking Capstone into the product module.** Put it in a test-only module; the product decode path must compile without it (SC4, D-01).
- **Scanning entropy over every section.** DGROUP (data) reaches a 7.40 window; only executable sections are candidates.
- **Reading `.bss` bytes.** `.bss` has no file bytes; reading at offset 0 returns the MZ header.
- **Treating category as an SSE classifier.** See Pattern 3.
- **Resolving the example VA without the image base.** `disasm 0x00401000` is RVA 0x1000 in thotd (ImageBase 0x00400000), which is outside every section. Use VA = ImageBase + RVA; the BEGTEXT start is VA `0x00410000`, and the entry point is VA `0x0057ABF2`.

## Don't Hand-Roll

| Problem | Don't Build | Use Instead | Why |
|---------|-------------|-------------|-----|
| x86 instruction boundaries, operand decode, flags, implicit registers | A decoder in Zig | Zydis 4.1.1 | Locked (D-01); a full 32-bit decoder with x87 and SSE is large and error-prone. Verified against Capstone on real code. |
| Oracle for SC4 | Hand-written expected output | Capstone 5.0.9 in test module | Independent decoder; used only in tests. |
| Intel syntax text | Own formatter | `ZydisFormatterInit(..., ZYDIS_FORMATTER_STYLE_INTEL)` | Verified output such as `fstp [0x00401000]`, `movss xmm0, dword ptr [ebp-0x08]`. |
| Entropy | — | Plain Shannon entropy over each section's file bytes, computed in Zig (a 256-counter loop) | Simple, deterministic; no library needed. Use the whole section, not a 64 KiB prefix (see Pitfalls). |

**Key insight:** The decoder is the one component where getting a boundary wrong silently corrupts later phases; delegating it to a tested library and checking it against a second one is the cheapest reliable path.

## Watcom PE Facts (measured on this machine)

Measured by running `inspect` and a read-only Python scan (`/tmp/research/scripts/pe_scan2.py`, `imports_sigs.py`) on the user's game files. No game bytes were copied into the repo.

| File | Sections | VirtualSize 0 | Uninit section with PointerToRawData 0 | HIGHLOW sites | Import DLLs (unique) | Delay directory |
|------|----------|---------------|------------------------------------------|---------------|----------------------|-----------------|
| thotd.exe | 8 | all 8 | `.bss` (raw size 7,459,840) | BEGTEXT 28,902 + DGROUP 21,730 = **50,632**, other types 0 | 11 (10 system + `gamebios.dll` required) | absent |
| gamebios.dll | 6 | all | `.bss` | BEGTEXT 621 + DGROUP 32 | 2 system | absent |
| thotdrun.exe | 6 | all | `.bss` | — | 3 system | absent |
| wgamecfg.exe | 6 | all | `.bss` | — | — | absent |
| dsetup32.dll | 5 | all | — | — | 6 unique (4 system; VERSION.dll and DSETUP.dll not on the system list, so required) | absent |
| isdbgn.dll | 8 | all | `.bss` (raw 0) | — | 4 unique (3 system; VERSION.dll required) | absent |

- thotd header values (read by the scan): machine `0x14c`, magic `0x10b`, ImageBase `0x00400000`, AddressOfEntryPoint RVA `0x0017ABF2` (VA `0x0057ABF2`, inside BEGTEXT), NumberOfRvaAndSizes 16.
- Relocation type: thotd and all six samples contain only HIGHLOW (type 3); no DIR64 or other types. Per-section counts sum exactly to the total 50,632, so the SizeOfRawData fallback covers every relocation target. [VERIFIED: scan]
- Import ordinals: some thunks have the high bit set. thotd `COMCTL32.dll` first-thunk entry `0x80000011`; `DSETUP.dll` in dsetup32 `0x8000000c`. Phase 2 prints names only, but the walker must not treat these as RVAs once Phase 6 reads IAT slots. [VERIFIED: scan]
- Duplicate DLL names differ in case: `USER32.dll` and `USER32.DLL`, `KERNEL32.dll` and `KERNEL32.DLL` (thotd). The existing case-insensitive dedup handles this.
- **No delay-load table exists in any sample on this machine.** Delay parsing is verified only by in-memory fixtures. [ASSUMED for real-world layout]

Phase 1 `inspect` output for thotd (run this session):

```
section=BEGTEXT vsize=0 (using raw 0x187000) rva=0x10000 offset=0x400
section=.bss vsize=0 (using raw 0x71d400) rva=0x870000 offset=0x0
import_dll=ole32.dll kind=system
...
import_dll=gamebios.dll kind=required
required module: gamebios.dll
```

## Protection and Self-Modifying-Code Checks (PE-02)

### Entropy (measured)

| Section (file) | Whole-section | Max 4 KiB window | First 64 KiB (pcrecomp) |
|----------------|---------------|------------------|-------------------------|
| thotd BEGTEXT (exec, code) | 6.08 | 6.74 | 6.51 |
| gamebios BEGTEXT (exec) | 6.45 | 6.52 | — |
| thotdrun BEGTEXT (exec) | 6.35 | 6.58 | — |
| wgamecfg BEGTEXT (exec) | 6.27 | 6.57 | — |
| dsetup32 .text (exec) | 6.43 | 6.52 | — |
| dsetup .text (exec) | 6.31 | 6.30 | — |
| isdbgn .text (exec) | 6.17 | 6.35 | — |
| thotd DGROUP (data, not exec) | 6.43 | **7.40** | — |
| thotd .reloc (data) | 6.64 | 6.80 | — |
| isdbgn .reloc (data) | 6.04 | 6.77 | — |

The "6.5" in D-04 is the first-64 KiB figure (pcrecomp's `describe_section`, `data[:65536]`, read this session). The whole-section figure is 6.08. Data sections reach 7.40, so an entropy rule must be restricted to executable sections.

**Recommended threshold:** flag an executable section with whole-section entropy **≥ 7.2**. Highest measured executable whole-section value is 6.45 (margin 0.75). The 7.2 value itself is [ASSUMED]: there is no packed 32-bit PE on this machine to calibrate against (Open Question 5).

### W+X (self-modifying code)

Section characteristics read from the header: thotd `BEGTEXT` `0x60000020` (executable, read, code, not writable); `DGROUP` `0xC0000040` (writable, read, not executable). No section in thotd or the other five samples has both write and execute. [VERIFIED: scan] The bit meanings `IMAGE_SCN_MEM_EXECUTE = 0x20000000` and `IMAGE_SCN_CNT_CODE = 0x20` are from pcrecomp (read this session); `IMAGE_SCN_MEM_WRITE = 0x80000000` and `IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x80` are [ASSUMED] from the PE format spec, consistent with the observed values.

Static flags cannot prove a section is never written at run time. The check is a warning, not a proof (Assumption A8).

### Byte-signature review (CONTEXT discretion item)

Source list: `pcrecomp/tools/pe/analyze_sections.py`, `PROTECTION_SIGS` (19 entries, read this session). Measured: each signature searched in 1,500 files (first 1,500 sorted files from `/usr/bin`, `/usr/lib` shared objects and .NET DLLs; these are x86-64, not 32-bit, so the rates approximate coincidence rates for ordinary binaries) and in the six 32-bit game PE files.

| Entry | Label | Ordinary files hit (of 1,500) | Game PE32 hit (of 6) | Decision | Reason |
|-------|-------|-------------------------------|----------------------|----------|--------|
| `BoG_` | SafeDisc (BoG_ marker) | 1 (`genspecialg`) | 0 | **Drop** as byte signature | Matches ordinary code. Section-name checks cover SafeDisc. |
| `stxt` | SafeDisc (stxt section) | 3 (`adb`, `bat`, `eza`) | 0 | **Drop** as byte signature | Matches ordinary code. Keep section names `stxt2` and `stxt371` as exact names. |
| `SafeDisc` | SafeDisc (string) | 0 | 0 | Keep, hint only | No hits; legitimate code rarely contains it. |
| `Macrovision` | SafeDisc / Macrovision | 0 | 0 | Keep, hint only | Vendor name may appear in documentation strings, so never a verdict on its own. |
| `secdrv` | SafeDisc (secdrv driver) | 0 | 0 | Keep, hint only | |
| `~df39` | SafeDisc marker | 0 | 0 | Keep, hint only | |
| `CLCD` | SafeDisc CLCD | 0 | 0 | Keep, hint only | Short uppercase token; hint only. |
| `dplayerx.dll` | SafeDisc loader dll | 0 | 0 | Keep, hint only | Specific name, not the legitimate `dplayx.dll`. |
| `.icd` | SafeDisc .icd payload | 1 (`cllayerinfo`) | 0 | **Drop** | Generic file-extension text; matches ordinary strings. |
| `AddD` | SecuROM (AddD marker) | **20** | **1** (`isdbgn.dll` at 0x1879D) | **Drop** | Confirmed false positive in both corpora; pcrecomp's own comment records the same false hit (`?AddData@DE_CChecksumMD5@@`). |
| `SecuROM` | SecuROM (string) | 0 | 0 | Keep, hint only | |
| `CMS_t` | SecuROM marker | 0 | 0 | Keep, hint only | |
| `UPX!` | UPX packer | 0 | 0 | Keep, hint only | UPX section names `UPX0`/`UPX1` are the strong signal. |
| `.aspack` | ASPack packer | 0 | 0 | **Drop** byte search | Dotted section name; keep exact section-name check. |
| `.adata` | ASProtect | 0 | 0 | **Drop** byte search | Dotted, ordinary-looking token; keep exact section name. |
| `PECompact` | PECompact packer | 0 | 0 | Keep, hint only | |
| `.petite` | Petite packer | 0 | 0 | **Drop** byte search | Keep exact section name. |
| `.vmp0` | VMProtect | 0 | 0 | **Drop** byte search | Keep exact section names `.vmp0`, `.vmp1`. |
| `.themida` | Themida | 0 | 0 | **Drop** byte search | Keep exact section name. |

Result: four dropped (`AddD`, `BoG_`, `.icd`, `stxt` as byte search), four dotted-name substrings dropped in favour of exact section-name matches, eleven kept as hints. Keep the section-name table from pcrecomp (`SUSPECT_SECTION_NAMES`) as exact 8-byte name comparisons. None of Watcom's names (`BEGTEXT`, `DGROUP`, `.bss`, `.idata`, `.edata`, `.reloc`, `.desc`, `.rsrc`) collides with that table. Whole-file byte search found **no** signature in thotd and no weak hint in any of the six game PE files except the `AddD` hit above.

### Verdict rules (recommended)

- **Refuse** (exit 1, `inspect` still lists sections, `disasm` and lifting refuse): an exact section-name match, or an executable section at ≥ 7.2 whole-section entropy.
- **Hint** (print a note, do not refuse): a weak byte signature alone.
- **Warn** (print, do not refuse): a W+X section; lifting is refused unless the config allow-list names that section (the new config key, Open Question 6).

## Decoder Facts (verified by probe)

Build: Zydis 4.1.1 sources with `-DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_ENCODER`, Encoder sources excluded, include paths `include/`, `src/` (for `Generated/`), and Zycore `include/`, `src/`. Verified to link and run against Zycore v1.5.2 without `src/API/`.

- Init and decode (header text, `include/Zydis/Decoder.h` lines 214-215 and 257-259, read by grep this session):

  ```
  ZYDIS_EXPORT ZyanStatus ZydisDecoderInit(ZydisDecoder* decoder, ZydisMachineMode machine_mode,
      ZydisStackWidth stack_width);
  ZYDIS_EXPORT ZyanStatus ZydisDecoderDecodeFull(const ZydisDecoder* decoder,
      const void* buffer, ZyanUSize length, ZydisDecodedInstruction* instruction,
      ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]);
  ```

- 32-bit mode: `ZYDIS_MACHINE_MODE_LEGACY_32` (`include/Zydis/SharedTypes.h`, line 83, read by grep) with `ZYDIS_STACK_WIDTH_32`.
- Visible vs implicit operands: `operand_count` includes hidden operands; `operand_count_visible` counts only explicit ones (verified: `push ebp` operand_count 3, visible 1; `ret` visible 0). Operand visibility enum (`SharedTypes.h` lines 302-316): `INVALID`, `EXPLICIT`, `IMPLICIT`, `HIDDEN`, i.e. values 0, 1, 2, 3. In the probe, the ST0 operand of `faddp st1, st0` is `IMPLICIT` (2); `eip`/`esp`/`eflags` in `call`/`ret`/`add` are `HIDDEN` (3).
- x87: `meta.isa_set == ZYDIS_ISA_SET_X87` (`EnumISASet.h` line 198) with `meta.category == ZYDIS_CATEGORY_X87_ALU` (`EnumInstructionCategory.h` line 117); `fcomp`, `fstp`, `fldcw`, `faddp`, `fld` all reported this way. `fcmov` family uses `ZYDIS_CATEGORY_FCMOV` (line 42).
- SSE: `ZYDIS_ISA_SET_SSE` (line 175) and `ZYDIS_ISA_SET_SSE2` (line 176); `pxor` is SSE2 with category `LOGICAL`.
- Control flow: categories `CALL`, `RET`, `UNCOND_BR`, `COND_BR`, `INTERRUPT`, `SYSCALL`, `SYSRET` (lines 21-107, verified present).
- Undecodable: `ZydisDecoderDecodeFull` returns a non-success status. Verified `ZYDIS_STATUS_DECODING_ERROR` (`Status.h` line 73) for `0f 04`, and `ZYDIS_STATUS_NO_MORE_DATA` (`Status.h` lines 66-67: `ZYAN_MAKE_STATUS(1u, ZYAN_MODULE_ZYDIS, 0x00u)`) for a truncated `fldcw`.

Capstone oracle (verified): `cs_open(CS_ARCH_X86, CS_MODE_32, &h)`, `cs_option(h, CS_OPT_DETAIL, CS_OPT_ON)`, `cs_disasm` (`capstone.h` line 656), `cs_free` (line 670); implicit registers in `cs_detail.regs_read`/`regs_write` (lines 411-418); `CS_OPT_SKIPDATA` makes undecodable bytes into `.byte` entries. Compile flags that were required: `-DCAPSTONE_HAS_X86 -DCAPSTONE_USE_SYS_DYN_MEM` (without the second, `cs_open` returns `CS_ERR_MEMSETUP`; the CMake option `CAPSTONE_USE_DEFAULT_ALLOC` maps to it).

### Oracle comparison results (verified)

| Input | Result |
|-------|--------|
| 17 hand-picked forms (integer, x87, SSE, SSE2, control flow, `ud2`, undecodable `0f 04`, truncated `fldcw`) | 0 mismatches in decodability or length |
| `gamebios.dll` BEGTEXT, file 0x400, 17,408 bytes | Zydis 6,108 instructions, 0 undecodable; Capstone 6,108 instructions, 0 `.byte`; all (address, length) pairs equal |
| thotd BEGTEXT, file 0x400, 1,601,536 bytes | First 397,731 instructions agree. First divergence at file offset `0x12184C` (RVA `0x13144C`): bytes `8e 08 00 00 8f 08 00 00 …` are a dword table. Zydis returns a non-success status (`0x80200003`; name not compared, see A10) for `8E /r` with reg = CS; Capstone decodes it as `mov cs, word ptr [eax]`. |

The divergence is data read as code, and the two decoders make different policy choices for an invalid encoding. The oracle test should therefore compare known code ranges (SC4 sample functions) and treat "Capstone decodes, Zydis rejects" as an explicit, named difference, not a silent pass.

Mnemonic naming differs: Capstone writes `je` where Zydis writes `jz` (verified for `74 05`). A mnemonic comparison needs an alias table.

### Linear sweep of thotd BEGTEXT (for D-06, verified)

Zydis, one-byte step on undecodable input, whole code section, file offset 0x400, 1,601,536 bytes:

- 565,351 instructions; 1,165 undecodable bytes; first undecodable at file offset `0x3042` (RVA `0x12C42`, VA `0x00412C42`; header-verified: BEGTEXT VA 0x10000 at raw pointer 0x400, ImageBase 0x400000), bytes `f0 27 2e 01 d9 44 24 0c …` (a LOCK-prefixed byte in a data area). Status `0x80200004` (header order says `ILLEGAL_LOCK`; not compared by name) [ASSUMED name].
- Groups: x87 113,507; SSE 60; SSE2 0; integer 374,479; control flow 53,615; other 23,690 (sum 565,351).
- Top mnemonics: `add` 132,244; `mov` 103,416; `push` 39,724; `pop` 27,384; `fld` 27,374; `fmul` 22,887; `fxch` 20,564; `call` 19,481; `fstp` 15,340; `sub` 11,276; `ret` 10,801; `cmp` 9,677.

`gamebios.dll` BEGTEXT: 6,108 instructions: x87 25, SSE 0, integer 4,251, control 1,437, other 395.

These counts include some data decoded as code (a linear sweep cannot separate them without Phase 3 function boundaries). The histogram output must say "linear sweep of the code section".

## Code Examples

### Decode and format a 32-bit instruction (C, verified compile and run)

```c
// Source: Zydis v4.1.1 headers, compiled with zig cc 0.17.1 against Zycore v1.5.2
ZydisDecoder dec; ZydisFormatter fmt;
ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
ZydisDecodedInstruction ins;
ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
ZyanStatus st = ZydisDecoderDecodeFull(&dec, buf, len, &ins, ops);
if (ZYAN_SUCCESS(st)) {
    char text[128];
    ZydisFormatterFormatInstruction(&fmt, &ins, ops, ins.operand_count, text, sizeof text, va, NULL);
    /* text, ins.length, ZydisMnemonicGetString(ins.mnemonic) */
}
```

Output observed: `fld st0` (len 2, X87, X87_ALU); `fldcw [0x00401000]` (len 6); `addps xmm0, xmm1` (SSE, SSE); `pxor xmm0, xmm0` (SSE2, LOGICAL); `call 0x00401015` (CALL); `jz 0x00401007` (COND_BR); `0f 04` → `ZYDIS_STATUS_DECODING_ERROR`.

### Calling Zydis from Zig 0.17.1 (verified with a workaround)

```zig
// Zig 0.17.1: @cImport is invalid. Generate the binding with `zig translate-c`
// (or addTranslateC in build.zig), then patch the 18 compile-time static-assertion
// lines that translate-c cannot evaluate. Patched binding verified to run:
const z = @import("zydis_c_patched.zig");
var dec: z.ZydisDecoder = undefined;
_ = z.ZydisDecoderInit(&dec, z.ZYDIS_MACHINE_MODE_LEGACY_32, z.ZYDIS_STACK_WIDTH_32);
var ins: z.ZydisDecodedInstruction = undefined;
var ops: [z.ZYDIS_MAX_OPERAND_COUNT]z.ZydisDecodedOperand = undefined;
const st = z.ZydisDecoderDecodeFull(&dec, &bytes, bytes.len, &ins, &ops);
// verified output: mnem=fld len=2 isa=X87 cat=X87_ALU
```

### Histogram group classifier (C, verified on real code)

```c
static const char *group_of(const ZydisDecodedInstruction *i) {
    if (i->meta.isa_set == ZYDIS_ISA_SET_X87) return "x87";
    switch (i->meta.category) {
        case ZYDIS_CATEGORY_CALL: case ZYDIS_CATEGORY_RET: case ZYDIS_CATEGORY_UNCOND_BR:
        case ZYDIS_CATEGORY_COND_BR: case ZYDIS_CATEGORY_INTERRUPT:
        case ZYDIS_CATEGORY_SYSCALL: case ZYDIS_CATEGORY_SYSRET: return "control";
        default: break;
    }
    switch (i->meta.isa_set) {
        case ZYDIS_ISA_SET_SSE:  return "SSE";
        case ZYDIS_ISA_SET_SSE2: return "SSE2";
        case ZYDIS_ISA_SET_I86: case ZYDIS_ISA_SET_PPRO: return "integer";
        default: return "other";
    }
}
```

Note: an SSE3/SSSE3/SSE4 instruction falls to `other` in this sketch; Open Question 4 decides whether it belongs under `SSE`.

### Capstone oracle setup (test module only, C, verified)

```c
csh h;
cs_open(CS_ARCH_X86, CS_MODE_32, &h);
cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
cs_option(h, CS_OPT_SKIPDATA, CS_OPT_ON);   /* undecodable bytes -> ".byte" entries */
cs_insn *ci = NULL;
size_t n = cs_disasm(h, buf, len, base_addr, 0, &ci);
/* compare (ci[k].address, ci[k].size) with Zydis, skipping mnemonic ".byte" */
cs_free(ci, n);
cs_close(&h);
```

## Build Recipe (verified commands; to be encoded in build.zig)

Zydis and Zycore (product module), as verified:

```
zig cc -std=c11 -O2 -DZYDIS_STATIC_BUILD -DZYDIS_DISABLE_ENCODER \
  -Ithird_party/zydis/include -Ithird_party/zydis/src \
  -Ithird_party/zycore/include -Ithird_party/zycore/src \
  <zydis src/*.c except Encoder.c, EncoderData.c> <zycore src/*.c> ...
```

- Exclude `src/Encoder.c` and `src/EncoderData.c`, and define `ZYDIS_DISABLE_ENCODER`. Both were used; the encoder was not built.
- Exclude `zycore/src/API/*` (pthread-dependent `Synchronization.c` fails to compile without extra defines; the decoder does not need it).
- `-w` was used in the probes; the real build should keep warnings on and check them (not verified).

Capstone (test module only), as verified:

```
zig cc -std=c11 -O1 -DCAPSTONE_HAS_X86 -DCAPSTONE_USE_SYS_DYN_MEM -DCAPSTONE_X86_ATT_DISABLE \
  -Ithird_party/capstone/include -Ithird_party/capstone \
  -Ithird_party/capstone/arch/X86 -c <core *.c> <arch/X86 *.c>
```

Compile each `.c` to its own object (a multi-file `zig cc -c` without `-o` wrote one object here). `CAPSTONE_X86_ATT_DISABLE` is optional (verified with it on).

In `build.zig`, follow thotd's pattern (`build.zig` lines 79 and 101: `addIncludePath(b.path(...))` and `addCSourceFiles(.{ .files = ..., .flags = ... })` on a module). Put Zydis on the product module; put Capstone and the oracle test on a separate test-only module that the `test` step depends on, so it is never linked into `pe-recomp`.

## Don't Hand-Roll (repeated for the planner)

- Decoder: Zydis. Oracle: Capstone, test only.
- Protection verdicts: exact section names (no substring search); entropy over executable sections only.

## Common Pitfalls

### Pitfall 1: `.bss` and any uninitialized section read as file bytes
**What goes wrong:** `rvaToOffset` maps a `.bss` RVA to file offset `delta`, which is inside the MZ header. `disasm` would decode header bytes; `inspect` prints `offset=0x0`.
**Why it happens:** Watcom leaves `PointerToRawData` 0 but a large `SizeOfRawData` (thotd: 7,459,840 bytes of zero-fill).
**How to avoid:** Return "no file bytes" when `pointer_to_raw_data == 0` or the uninitialized-data flag is set; refuse `disasm` there with the address.
**Warning signs:** `section=.bss ... offset=0x0` in `inspect`.

### Pitfall 2: Entropy on data sections
**What goes wrong:** thotd DGROUP reaches a 7.40 window; a rule over all sections flags a normal game.
**How to avoid:** executable sections only; whole-section value, not a 64 KiB prefix (prefix value 6.51 vs whole 6.08 for thotd BEGTEXT, so the prefix overstates code entropy).

### Pitfall 3: Linear sweep runs into data
**What goes wrong:** thotd BEGTEXT has 1,165 undecodable bytes and a dword table decoded as `mov cs, …` by Capstone. A histogram or oracle over the whole section mixes data into code counts.
**How to avoid:** D-03 stays strict in `disasm` (stop and report). For the histogram, label it a linear sweep. The oracle compares known code ranges.

### Pitfall 4: Decoder policy differences on invalid encodings
**What goes wrong:** Zydis rejects `8E /r` with reg = CS; Capstone decodes it. A test expecting Capstone's answer fails on bytes that are data in practice.
**How to avoid:** Treat the difference as a named expected divergence; keep the oracle on ranges that decode cleanly in both.

### Pitfall 5: Category-based SSE classification
**What goes wrong:** `pxor` is `LOGICAL`; `movss` is `DATAXFER`. Counting by category misses SSE/SSE2 forms (the SC5 requirement to show SSE counts).
**How to avoid:** Pattern 3 (ISA set for x87/SSE/SSE2; category for control flow).

### Pitfall 6: Ordinal thunks treated as RVAs
**What goes wrong:** `first_thunk_entry` values with the high bit set (`0x80000011` in COMCTL32) read as addresses. Phase 2 prints names only, but Phase 6 will need the rule.
**How to avoid:** Test with an ordinal fixture now; document the high-bit rule in the walker.

### Pitfall 7: The example address is outside the image
**What goes wrong:** `disasm 0x00401000 --len 64` on thotd (ImageBase `0x400000`) is RVA `0x1000`; sections start at RVA `0x10000`. The command must fail cleanly, not decode header bytes.
**How to avoid:** Compute VA − ImageBase, then find the section; refuse "address not in any section". Use VA `0x00410000` (BEGTEXT start) or the entry `0x0057ABF2` in the example.

### Pitfall 8: Capstone 6 Alpha and Capstone without `CAPSTONE_USE_SYS_DYN_MEM`
**What goes wrong:** Alpha releases change instruction naming; a build without the allocator define fails at `cs_open` with `CS_ERR_MEMSETUP` (observed).
**How to avoid:** Pin 5.0.9 and the define set above.

### Pitfall 9: Mnemonic naming in the oracle
**What goes wrong:** Capstone `je` vs Zydis `jz` (verified) makes a naive string comparison fail.
**How to avoid:** Compare (address, length, decodability) first; use an alias table for mnemonics.

## State of the Art

| Old Approach | Current Approach | When Changed | Impact |
|--------------|------------------|--------------|--------|
| Capstone for analysis-grade operand detail | Zydis 4.x for decode, Capstone as oracle | — | Decoder choice locked in D-01. |
| `@cImport` for C headers | `zig translate-c` / `addTranslateC` | Zig 0.17.x (`@cImport` invalid in 0.17.1) | Binding must come from the build system; verified workaround for Zydis. |

**Deprecated/outdated:**
- `@cImport`: invalid builtin in Zig 0.17.1 (verified).
- Capstone 6.0.0-Alpha: pre-release (STACK.md); not used.

## Assumptions Log

> Claims tagged `[ASSUMED]` in this research. Each needs user or planner confirmation before it becomes a locked decision.

| # | Claim | Section | Risk if Wrong |
|---|-------|---------|---------------|
| A1 | Packed or encrypted executable code has whole-section entropy ≥ 7.2 | Protection checks | False negatives on real packers; no packed 32-bit sample on this machine. Calibrate if one is supplied. |
| A2 | Watcom never sets `PointerToRawData` nonzero for uninitialized sections | Pattern 2 | Seen in all six samples; a different linker could break the zero-fill rule. |
| A3 | Delay-load descriptor layout (RVA form, Attributes bit 0) matches the MS spec | PE-01 | No delay table in any sample; fixture-only evidence. |
| A4 | Capstone and Zydis as a test module in `build.zig` (sources listed in Build Recipe) builds cleanly under `zig build test` with warnings on | Build | Probes used `-w`; warnings not checked. |
| A5 | SSE3 and later belong under the `SSE` group | Histogram | Watcom output has SSE 60 and SSE2 0 in thotd; the choice affects counts only. |
| A6 | The "Zycore 1.5.0" in D-01 would also build with Zydis 4.1.1 | Standard Stack | Not tested; 1.5.2 is what was built. |
| A7 | `IMAGE_SCN_MEM_WRITE = 0x80000000` and `IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x80` | W+X check | Consistent with observed flags; from the PE spec, not fetched. |
| A8 | Static section flags are enough to warn about self-modifying code | W+X check | A section written at run time without W+X flags would not be warned. |
| A9 | `ImageBase` at optional-header offset 28 and `AddressOfEntryPoint` at 16 (PE32) | Layout | Scan returned plausible values for thotd (`0x00400000`, RVA `0x17ABF2`); standard layout from the PE spec. |
| A10 | Zydis statuses `0x80200003` (BAD_REGISTER) and `0x80200004` (ILLEGAL_LOCK) by header order | Pitfall 3 | Only `0x80200000` (NO_MORE_DATA) and `0x80200001` (DECODING_ERROR) were compared by name in the probe. |
| A11 | `disasm` should map an address through `ImageBase` (VA), not as RVA | disasm | Recorded as Open Question 2. |

**If this table is empty:** All claims verified or cited. (Not the case here; A1-A11 need confirmation.)

## Open Questions (all RESOLVED; each item carries its resolution and the plan task that implements it)

1. **(RESOLVED: Zycore v1.5.2 pinned, plan 02-01 Task 1 Step 2; D-01 wording corrected in commit 06152e5.) Zycore version (D-01 locked text says 1.5.0).**
   - What we know: Zydis 4.1.1's wrap file pins zycore-c v1.5.2 (`source_hash = 943f91eb…`, verified). The probe was built and run against v1.5.2.
   - What's unclear: whether 1.5.0 also builds.
   - Recommendation: pin v1.5.2 and record that D-01's "1.5.0" was the minimum from the release notes. **Needs your confirmation** (it touches a locked decision).

2. **(RESOLVED: VA = ImageBase + RVA; plan 02-01 Task 1 Step 7 and plan 02-03 Task 1.) Is `disasm <hexVA>` a VA (ImageBase + RVA) or an RVA?**
   - What we know: the CONTEXT example `0x00401000` is RVA `0x1000` for thotd (outside sections). Phase 1 configs use VA-style addresses (`0x401000`, `0x410000`).
   - Recommendation: VA. Use `0x00410000` in the demo; the entry VA is `0x0057ABF2`. **Confirm.**

3. **(RESOLVED: exit 1; plan 02-01 Task 1 Step 7 and plan 02-04 Task 3.) Exit code for undecodable bytes.**
   - Recommendation: 1 (input-class failure, same as rejections). Discretion item; no conflict with Phase 1 convention.

4. **(RESOLVED: plan 02-05 Task 1 decides the groups. SSE2MMX goes in the SSE2 group per this recommendation; MMX stays in the other group.) Which ISA sets count as `SSE` in the histogram (D-06 has only SSE and SSE2 groups).**
   - Recommendation: `SSE` = `ZYDIS_ISA_SET_SSE` and the SSE3/SSSE3/SSE4 family; `SSE2` = `ZYDIS_ISA_SET_SSE2` and `ZYDIS_ISA_SET_SSE2MMX`; MMX stays in other (resolved decision, plan 02-05 Task 1). thotd has SSE 60 and SSE2 0, so this matters little for thotd.

5. **(RESOLVED: 7.2, executable sections only, whole-section, flagged as uncalibrated; plan 02-04 Task 1.) Entropy threshold calibration.**
   - What we know: executable sections in six game files: 6.17-6.45 whole-section. No packed 32-bit PE on this machine.
   - Recommendation: 7.2 (A1). The planner can add a synthetic high-entropy section test, which tests the detector, not the threshold. A real packed sample (e.g. a UPX-packed 32-bit PE, supplied by the user, never committed) would calibrate it.

6. **(RESOLVED: config key in plan 02-04 Task 2; W+X and hint lines in plan 02-04 Task 3.) Lifting refusal policy for W+X and weak hints.**
   - Recommendation: W+X warns and refuses lift unless the config allow-list names the section (new key, e.g. `[code] allow_writable_executable = ["SECNAME"]`; the config parser rejects unknown keys, so the key must be added to the schema). Weak hints print but never refuse.

7. **(RESOLVED: corrected in commit 06152e5; the 01-04 SUMMARY now says 11.) Phase 1 DLL count.**
   - What we know: current `inspect` on `game/thotd.exe` prints 11 `import_dll` lines (10 system, `gamebios.dll` required); the 01-04 SUMMARY says "10 import DLLs (9 system)". The code and this scan agree on 11.
   - Recommendation: correct the SUMMARY (documentation only), not the code. **Confirm** the user's extracted folder is the same file as `game/thotd.exe`.

8. **(RESOLVED: hand-written extern declarations over a flat C shim, plan 02-01 Task 1 Step 5.) Zig binding route.**
   - What we know: translate-c output needs 18 static-assertion lines stripped; the patched binding ran.
   - Options: (a) generate with `addTranslateC` plus a build-time patch step; (b) hand-written `extern` declarations for the used subset with a C `sizeof` check. Pick in the spike.

## Environment Availability

| Dependency | Required By | Available | Version | Fallback |
|------------|------------|-----------|---------|----------|
| Zig | Build, tests, C compilation | ✓ | 0.17.1 (`/usr/bin/zig`) | — |
| `zig cc` (bundled Clang) | Zydis, Zycore, Capstone | ✓ | via Zig 0.17.1 | — |
| System clang | Not used for production | ✓ | 23.1.5 | Do not use (STACK.md: LLVM mismatch) |
| Zydis 4.1.1 source | Product decoder | ✓ fetched this session | v4.1.1 | Vendor the tarball |
| Zycore v1.5.2 source | Zydis runtime | ✓ fetched this session | v1.5.2 | Vendor the tarball |
| Capstone 5.0.9 source | Oracle | ✓ fetched this session | 5.0.9 | Vendor the tarball |
| Game files (thotd) | Verification | ✓ `/home/galib/recomp-builds/thotd-recomp/game/` | — | Tests must skip when `PE_RECOMP_ORACLE_EXE` is unset |
| Python 3 | Research scripts only | ✓ | 3.14.10 | — |
| Wine | Not needed | ✗ | — | Not used (out of scope) |
| Packed 32-bit PE sample | Threshold calibration | ✗ | — | Synthetic fixtures; Open Question 5 |
| Delay-load PE32 sample | Delay parsing | ✗ | — | In-memory fixtures only (A3) |

**Missing dependencies with no fallback:** none.
**Missing dependencies with fallback:** packed sample and delay-load sample (fixtures only).

## Validation Architecture

> Included: `workflow.nyquist_validation` is not set to false.

### Test Framework

| Property | Value |
|----------|-------|
| Framework | Zig 0.17.1 built-in `test` blocks (`zig build test`) |
| Config file | `build.zig` (`test` step, Phase 1) |
| Quick run command | `zig build test` |
| Full suite command | `zig build test --summary all` |

### Phase Requirements → Test Map

| Req ID | Behavior | Test Type | Automated Command | File Exists? |
|--------|----------|-----------|-------------------|-------------|
| PE-01 | Sections, VirtualSize-0 fallback, uninitialized section returns no file bytes | unit | `zig build test` (pe32 tests) | ❌ Wave 0 (new cases) |
| PE-01 | Import names incl. delay; ordinal thunk not treated as RVA | unit | `zig build test` (imports tests) | ❌ Wave 0 (ordinal + delay fixtures) |
| PE-01 | HIGHLOW counts per section; total | unit | `zig build test` (reloc tests) | ❌ Wave 0 |
| PE-02 | Exact section name → refuse; exec entropy ≥ 7.2 → refuse; data section high entropy → no refuse | unit | `zig build test` (protect tests) | ❌ Wave 0 |
| PE-02 | Weak signature alone → hint, no refuse; W+X → warning | unit | `zig build test` | ❌ Wave 0 |
| PE-02 | `disasm` refuses flagged file, exit 1 | unit | `zig build test` (CLI test) | ❌ Wave 0 |
| DEC-01 | 17-case decode table (length, mnemonic, ISA, category, visibility) | unit | `zig build test` (x86 tests) | ❌ Wave 0 |
| DEC-01 | Undecodable prints address and bytes, exit non-zero; truncated reports NO_MORE_DATA | unit | `zig build test` | ❌ Wave 0 |
| DEC-01 | VA outside every section → refuse | unit | `zig build test` | ❌ Wave 0 |
| SC4 | Zydis vs Capstone: decodability and length agree on the 17-case table | unit (oracle) | `zig build test` (oracle step) | ❌ Wave 0 |
| SC4 | Real code: `gamebios.dll` BEGTEXT, 6,108 instructions, 0 divergence | integration (env-gated) | `PE_RECOMP_ORACLE_EXE=<gamebios.dll> zig build test` | ❌ Wave 0 (skips if unset) |
| SC5 | Histogram groups and top mnemonics on a known byte sequence | unit | `zig build test` | ❌ Wave 0 |
| SC5 | Real: `inspect --histogram` on thotd BEGTEXT shows x87 113,507, SSE 60 | manual (user file) | `pe-recomp inspect --histogram game/thotd.exe` | manual |

### Sampling Rate

- **Per task commit:** `zig build test`
- **Per wave merge:** `zig build test --summary all`
- **Phase gate:** full suite green, plus manual run of `inspect --histogram` and `disasm` on the user's game file (outside the repo) before `/gsd-verify-work`.

### Wave 0 Gaps

- [ ] `third_party/zydis/`, `third_party/zycore/`, `third_party/capstone/` — vendored sources and LICENSE files, with the SHA-256 values above recorded in a README.
- [ ] `build.zig` — product C module (Zydis + Zycore, Encoder excluded), test-only Capstone module, translate-c binding step.
- [ ] `src/x86/` — decode, classifier, histogram, binding.
- [ ] `src/pe/protect.zig` — protection verdicts (new).
- [ ] `src/pe/pe32.zig` — `image_base`, `entry_rva`, zero-fill rule in `rvaToOffset` (fix the `.bss` defect).
- [ ] Fixture builder extensions in `pe32.zig`: VirtualSize-0 section; uninitialized section; delay table (RVA form); ordinal thunk; HIGHLOW blocks; high-entropy executable section (deterministic PRNG); W+X section.
- [ ] Oracle test file (`test/oracle_capstone.zig`) reading `PE_RECOMP_ORACLE_EXE` from the environment; skip with a named message when unset.
- [ ] Config schema: new W+X allow-list key and its parser/unknown-key test.

**Test data rule:** all fixtures are built in memory or in `std.testing.tmpDir`; the env-gated oracle reads the user's file read-only and never writes; `git status` stays clean (ROADMAP criterion 4 pattern from Phase 1).

## Security Domain

> Included: `security_enforcement` is not set to false.

### Applicable ASVS Categories

| ASVS Category | Applies | Standard Control |
|---------------|---------|-----------------|
| V2 Authentication | no | — |
| V3 Session Management | no | — |
| V4 Access Control | no | Input is read-only; the tool writes nothing to game files. |
| V5 Input Validation | yes | Bounded reads with u64 arithmetic (Phase 1 pattern); reloc-block loop must advance and stay in bounds; section count and DLL count caps (Phase 1). |
| V6 Cryptography | no | Entropy is a heuristic, not cryptography; no crypto is added. |

### Known Threat Patterns for this stack

| Pattern | STRIDE | Standard Mitigation |
|---------|--------|---------------------|
| Out-of-bounds read from a crafted header (section, directory, reloc block) | Information disclosure / DoS | Bounds-check every offset with u64 before reading; reject, do not clamp silently. |
| Relocation-block loop that does not advance (block size < 8 or past the end) | DoS | Stop or reject when block size < 8 or exceeds the remaining bytes (the scan's loop breaks on `blk < 8`). |
| Crafted entry point or RVA that maps to header bytes (`.bss` at offset 0) | Tampering (wrong bytes decoded) | Zero-fill rule in `rvaToOffset` (Pitfall 1). |
| Undecodable or long byte sequence in `disasm` | DoS (long input) | Zydis reads at most its maximum instruction length per step; `--len` is capped (choose a cap; not verified). |
| Supply chain: vendored C source | Tampering | Pin tags, record SHA-256 (Standard Stack), keep Capstone out of the product module. |
| Test code writing into the game folder | Tampering | Tests read the user file read-only; fixtures in temp dirs only. |

## Project Constraints (from AGENTS.md)

- Tool language is Zig; host runtimes are C. The decoder is C (Zydis), linked into the Zig tool; this follows the vendored-library pattern and is not a new language for the tool.
- 32-bit x86 Windows input only; 64-bit deferred (ARCH-01 in v2).
- No game bytes committed to the repository; game-derived output is gitignored (`game/`, `src/recomp/gen/` in `.gitignore`).
- Linux first (milestone 1); no Windows- or Android-specific code in Phase 2.
- Toolchain not pinned; the build reports the zig version it used (BLD-03; Phase 1 `build.zig` prints `zig {s}`). Do not add a `minimum_zig_version` pin.
- Edits go through a GSD workflow (`/gsd-execute-phase` for planned phase work).
- Reference projects (pcrecomp, thotd-recomp) are read for design only; no code is copied. The pcrecomp signature list and section-name table were used as data, not code.

## Sources

### Primary (HIGH confidence)
- Zydis v4.1.1 tarball (GitHub archive), compiled and run with `zig cc` 0.17.1 — `include/Zydis/Decoder.h`, `SharedTypes.h`, `Status.h`, `EnumISASet.h`, `EnumInstructionCategory.h`, `DecoderTypes.h`; decode and comparison probes.
- Zycore-c v1.5.2 tarball (SHA-256 `943f91eb…`, matches `dependencies/zycore.wrap`) — compiled and linked.
- Capstone 5.0.9 tarball (GitHub archive) — `include/capstone/capstone.h`, `x86.h`, `CMakeLists.txt` (lines 59, 112-115), compiled and run.
- `pe-recomp` Phase 1 source, read this session: `src/pe/pe32.zig` (`identify`, `readLayout`, `rvaToOffset`), `src/pe/imports.zig` (`system_dlls`), `src/inspect.zig`, `src/main.zig`; and the built binary `zig-out/bin/pe-recomp`.
- Phase 1 summaries 01-01 to 01-04 (read this session).
- Game files at `/home/galib/recomp-builds/thotd-recomp/game/` (read-only scans; `thotd.exe`, `gamebios.dll`, `thotdrun.exe`, `wgamecfg.exe`, `dsetup32.dll`, `dsetup.dll`, `isdbgn.dll`).

### Secondary (MEDIUM confidence)
- `pcrecomp/tools/pe/analyze_sections.py` (`PROTECTION_SIGS`, `SUSPECT_SECTION_NAMES`, `describe_section`), read this session; used as data, not code.
- `.planning/research/STACK.md` (Zydis 4.1.1 date, Zycore minimum 1.5.0, Capstone 6 Alpha warning) — prior research in this repo.
- `thotd-recomp/build.zig` lines 79, 101, 129 — `addIncludePath` and `addCSourceFiles` on a module; pattern only.

### Tertiary (LOW confidence)
- PE format spec bit values not fetched in this session (`IMAGE_SCN_MEM_WRITE`, `IMAGE_SCN_CNT_UNINITIALIZED_DATA`, delay-load layout) — see Assumptions A3, A7.

## Metadata

**Confidence breakdown:**
- Standard stack: HIGH — tags, hashes and build verified by compiling and running.
- Architecture: HIGH for decoder and zero-fill rule; MEDIUM for the module split (not yet built in `build.zig`).
- Pitfalls: HIGH — each observed on the user's files or the probes.
- Protection threshold: MEDIUM — measured on executable sections; no packed sample to calibrate (A1).
- Delay-load parsing: LOW — no sample (A3).

**Research date:** 2026-12-16
**Valid until:** 2026-01-16 for the Zig binding (Zig 0.17.x changes quickly); 30 days for the decoder pins (stable tags).
