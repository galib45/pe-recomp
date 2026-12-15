# Architecture Research

**Domain:** Static recompilation toolchain (32-bit x86 PE to LLVM IR, native Linux / Windows / Android builds)
**Researched:** 2026-12-15
**Confidence:** MEDIUM overall (HIGH for the PE/x86 component breakdown; MEDIUM for build order; LOW for claims about other recompilers, which were not re-checked in this pass)

**Sources read for this pass:** `pe-recomp/.planning/PROJECT.md`; `thotd-recomp/README.md` and `AGENTS.md`; `thotd-recomp/scripts/lifter/` (`run_lift.py`, `seeds.py` headers); `thotd-recomp/third_party/pcrecomp/README.md` (pipeline table and runtime list). Lessons from the reference are drawn from these files. Nothing was copied.

## Standard Architecture

### System Overview

```
 USER INPUT (never committed)
 ┌──────────────────────────────────────────────────────────────────┐
 │  .cue+.bin   │   ISO   │   ZIP   │   extracted folder             │
 └──────┬───────────────────────────────────────────────────────────┘
        ▼
 ┌──────────────────────────────────────────────────────────────────┐
 │ [A] Input / VFS layer  (container readers, one read(path) API)   │
 │      + CDDA track extraction (Redbook audio from .bin)           │
 └──────┬───────────────────────────────────────┬───────────────────┘
        │ exe bytes                             │ data files, audio
        ▼                                       ▼
 ┌────────────────────────┐          ┌──────────────────────────────┐
 │ [B] PE loader/parser   │          │ [K] Asset packer             │
 │ headers, sections,     │          │ folder copy (Linux/Win)      │
 │ imports, relocs, TLS,  │          │ APK asset bundle (Android)   │
 │ exports, resources     │          └──────────────────────────────┘
 └──────┬─────────────────┘
        │ Module model (+ guest image bytes)
        ▼
 ┌────────────────────────┐        ┌───────────────────────────────┐
 │ [C] x86 decoder        │◄───────│ [D] Analysis                  │
 │ 32-bit ISA, x87, MMX,  │ insns  │  seeds, recursive-descent CFG,│
 │ SSE as found           │        │  function bounds, jump tables,│
 └────────────────────────┘        │  indirect-site classification,│
                                   │  ABI/calling-convention model, │
                                   │  import call sites             │
                                   └──────┬──────────────┬─────────┘
                                          │ Program       │ import map
                                          ▼               ▼
 ┌────────────────────────┐   ┌───────────────────────────────────────┐
 │ [E] IR lifter         │──►│ [F] IR emit + manifest                │
 │ x86 semantics ->      │   │ textual .ll per function group,       │
 │ LLVM IR, flags, x87,  │   │ deterministic names, content hashes  │
 │ SEH/setjmp pads       │   └──────────────┬────────────────────────┘
 └────────────────────────┘                  │ .ll + manifest
                                             ▼
 ┌───────────────────────────────────────────────────────────────────┐
 │ [G] Per-target codegen  (LLVM -O2 via clang/zig cc/llc)           │
 │       linux-x86_64 | windows-x86_64 | android-arm64/x86_64       │
 └──────┬──────────────────────────────────────────────┬─────────────┘
        │ objects                                      │
        ▼                                              ▼
 ┌────────────────────────────┐         ┌──────────────────────────────┐
 │ [H] Runtime (C)            │────────►│ [I] Link + package            │
 │ guest memory, dispatch,    │  libs   │ ELF / PE / APK, copies or     │
 │ SEH, callbacks, shims per  │         │ bundles assets (from K)      │
 │ DLL, host backends         │         └──────────────────────────────┘
 │ (SDL2, Win32, JNI)         │
 └────────────────────────────┘
```

Note: [H] is not built by the tool at all for the lifted program. It is a fixed C library compiled per target. The tool generates only the shim table (name to shim id) and the dispatch table (guest address to function symbol).

### Component Responsibilities

| Component | Responsibility | Typical Implementation (Zig tool unless noted) |
|-----------|----------------|-----------------------------------------------|
| **A. Input / VFS** | Turn cue/bin, ISO, ZIP or folder into one read-only file namespace. Extract CDDA audio tracks from the `.bin`. | Zig readers: raw 2352-byte sector reader (Mode 1 / Mode 2 form 1 user-data offset), ISO 9660 directory walk, ZIP central directory, plain fs. Each reader exposes `open/read/list`. |
| **B. PE loader/parser** | Parse DOS/PE headers, section table, import directory (IAT slots by DLL and name or ordinal), base relocations, TLS directory, exports, resource tree. Produce a Module model. No code decoding here. | Zig, pure data parsing. Output is a plain struct plus the raw image bytes. |
| **C. x86 decoder** | Decode 32-bit instructions into a neutral form: opcode, operands, prefixes, length, flags read/written. | Zig table-driven decoder. Also serves as the disassembler for debugging and for the instruction histogram that tells you which x87/SSE/MMX forms the game needs. |
| **D. Analysis** | Find functions and their boundaries, follow control flow, resolve jump tables, classify indirect calls and jumps, infer each function's ABI, and locate every call to an import. Output is a `Program`. | Zig. The hardest component. Heuristics plus a seed list (manually curated addresses that the scanner misses). |
| **E. IR lifter** | Translate each instruction in each function into LLVM IR. Models registers as SSA values or allocas, condition flags, the x87 stack, and the guest memory access. | Zig, emitting IR text. |
| **F. IR emit + manifest** | Write `.ll` files grouped into units (for incremental builds), with deterministic symbol names, plus a manifest of hashes, the dispatch table and the shim table. | Zig. Deterministic output is what makes incremental rebuilds and diffs against thotd-recomp possible. |
| **G. Codegen** | Optimise the IR and produce target objects. | LLVM via `clang`/`zig cc` (or `llc`) per target triple. Never hand-written. |
| **H. Runtime** | Guest memory, guest-to-host and host-to-guest calls, indirect-dispatch lookup, SEH and setjmp support, the Win32/DirectX shims, and the per-platform backends. | C, shared logic in `common/`, platform code in `linux/`, `windows/`, `android/`. Mirrors the thotd-recomp layout, with the same learning-only rule for the references. |
| **I. Link + package** | Link objects with the runtime. Write the ELF, the PE or the APK. Place data files (folder copy, or packed into the APK). | Zig build for host-side linking; Gradle or CMake for Android packaging. |
| **K. Asset packer** | Copy or bundle game data and CDDA audio into the target layout. Never commit it. | Zig, reading through A. |

## Recommended Project Structure

```
pe-recomp/
├── tool/                       # the Zig recompiler (the "lifter")
│   ├── vfs/                    # A: cue/bin, iso9660, zip, folder readers; CDDA extraction
│   ├── pe/                     # B: PE parser -> Module model (no decoding)
│   ├── x86/                    # C: decoder, instruction table, disassembler for debugging
│   ├── analysis/               # D: seeds, CFG, functions, jump tables, indirect sites, ABI, imports
│   │   ├── seeds/              #    curated seed lists and the scan that proposes new seeds
│   ├── lift/                   # E: per-instruction lifting, flags, x87, SEH/setjmp pads
│   ├── emit/                   # F: .ll writer, unit grouping, manifest, dispatch and shim tables
│   ├── package/                # I/K: per-target layout, asset placement, APK packing
│   └── cli/                    # entry points: inspect, lift, build
├── runtime/                    # H: C host runtime (fixed, not generated)
│   ├── common/                 # guest memory, dispatch, SEH, shim registration, shared logic
│   ├── shims/                  # one file per DLL family: kernel32, user32, gdi32, ddraw, dsound, winmm
│   ├── linux/                  # SDL2 backend, Linux main, file access
│   ├── windows/                # Win32 backend
│   └── android/                # JNI glue, asset unpacking, controls
├── android/                    # Gradle project, consumes the runtime and the packed assets
├── test/
│   ├── decoder/                # decode golden tests, compared with objdump output
│   ├── lift/                   # per-instruction lift tests (run the IR, compare with the CPU state)
│   └── diff/                   # differential harness against thotd-recomp output and frame dumps
└── .planning/
```

### Structure Rationale

- **tool/ is split by stage, one directory per arrow in the data-flow diagram.** Each stage reads the previous stage's output type and nothing else. That keeps the decoder testable without a PE and the lifter testable without a disc image.
- **runtime/ is fixed C, not generated.** The lifted code only calls into it through a small, stable interface: the guest memory base, the dispatch call, and the shim ids. Generated code stays out of the runtime, which keeps the runtime's build independent of the game.
- **The input layer is isolated because it is the only place that knows the distribution format.** The rest of the tool sees paths and bytes. Adding a new container later touches one reader.
- **Seeds are data, not code.** The reference keeps a generated seed list that a script rewrites. Keep the same split: a hand-editable list plus a scanner that proposes additions.

## Architectural Patterns

### Pattern 1: Stage pipeline with typed intermediate products

**What:** Each stage consumes one typed product and emits the next: bytes, then Module, then instructions, then Program, then IR units, then objects, then a package.
**When to use:** Always here. The whole project is one-way data flow with no back edges.
**Trade-offs:** Easy to test and to cache per stage. The cost is that a fact discovered late (say, a jump table found during lifting) needs a loop back into analysis. Handle that with an explicit "re-analyse these addresses" input, not by letting the lifter mutate the Program.

```
bytes -> Module -> insns -> Program -> .ll units -> objects -> package
```

### Pattern 2: Guest memory as a base pointer, not fixed addresses

**What:** Guest memory is one host allocation. Every guest address `a` becomes `base + a` in the IR. The image is not mapped at 0x00400000.
**When to use:** This is a design decision for the new tool, and it is the main place where this project should differ from the reference.
**Trade-offs:**
- The reference's Windows build needs the image at 0x00400000 (its `AGENTS.md` records that Wine always commits 0x00332000 to about 0x00430000, so 0x00400000 is unavailable there). It also needs a relocation hack and a 32-bit host. A base-pointer model removes both constraints and allows a 64-bit host.
- Cost: one add per guest memory access. LLVM can often fold it when the base is a known `noalias` argument. Measure it on the first build before optimising further.
- Host pointers passed to shims must be translated from guest addresses. Put that in one function in the runtime, so every shim goes through it.

### Pattern 3: Indirect control flow through one dispatch table

**What:** Every function whose address is taken, or that is a target of an unresolved indirect jump or call, is listed in a table keyed by guest address. Indirect transfers look the target up in that table. An unknown target stops the program with the address printed.
**When to use:** Always, for the function-pointer tables and vtables that 1998 Windows games use heavily.
**Trade-offs:** The lookup is a cost on every indirect call. Resolve direct jump tables statically in analysis to avoid it there. The reference uses a generated dispatch file and a seed list for targets the scanner misses. Plan for the "unknown target" failure to be loud, so missed functions show up in testing rather than as silent corruption.

### Pattern 4: Shims generated from the import table, not written by hand per call

**What:** The tool reads the IAT and writes a manifest: each import slot maps to a `(dll, name-or-ordinal)` pair and then to a shim id. The runtime registers implementations by name. An import with no implementation gets a generated stub that logs the name and aborts.
**When to use:** Always. The list of imports for a given game is finite and known at lift time. This is what makes "which API is missing" a build-time fact instead of a crash in the middle of a level.
**Trade-offs:** The runtime and the manifest must agree on names, so the manifest format needs to be versioned. Duplicate registration: the reference's rule is that the first registration of a name wins. Keep that rule and state it in the runtime header.

### Pattern 5: Units for incremental builds

**What:** Generated IR is grouped into fixed-size units (the reference uses 28 files for one game). Each unit's name is stable and each unit has a content hash in the manifest.
**When to use:** From the first lift. Without it, a one-function change recompiles the whole game.
**Trade-offs:** Grouping by address keeps related functions together and makes diffs readable. Grouping by call graph gives better inlining but reshuffles units on every change. Choose address order, and let LLVM do inlining inside a unit.

## Data Flow

### Build-time flow

```
[user input] --(A)--> exe bytes + data files + CDDA tracks
exe bytes --(B)--> Module (sections, imports, relocs, TLS)
Module + bytes --(C)--> instructions
instructions + seeds --(D)--> Program (functions, CFG, jump tables,
                                indirect sites, ABI, import call sites)
Program --(E)--> IR per function --(F)--> .ll units + manifest
                                          + dispatch table + shim table
.ll units --(G)--> objects per target
objects + runtime (H) --(I)--> executable or APK
data files + CDDA --(K)--> beside the executable, or in the APK
```

### Run-time flow

```
main (runtime)
  -> allocate guest memory; copy image sections to base + RVA
  -> apply relocations (or rely on the base-pointer model: pointers in data are rebased)
  -> set up TLS, the initial stack, the SEH chain head in guest memory
  -> call the entry point (lifted code)
      lifted code --direct call--> lifted code
      lifted code --import call--> shim (host C) --host API--> SDL2 / Win32 / JNI
      shim --guest callback (WndProc, enum callbacks)--> dispatch table --> lifted code
      lifted code --indirect call--> dispatch table --> lifted code
      lifted code --exception or longjmp--> landing pad (SEH / setjmp)
```

### Key Data Flows

1. **Import binding:** the IAT slot in the image is found by (B). The analysis (D) finds each call through that slot. The lifter (E) emits a call to the shim id from the manifest, not an indirect call through guest memory. The runtime never has to patch the IAT.
2. **Callbacks into the guest:** a host function that receives a guest function pointer (for example a DirectX enumeration callback) must go through the dispatch table. The shim must not call the guest directly, because the calling convention must match the guest's ABI as recovered in (D).
3. **Assets:** the data-file path the game opens is a guest string. The shim for file I/O resolves it against the VFS layout that (K) produced, so the same code works for folder and APK layouts.
4. **CDDA audio:** the Redbook tracks in the `.bin` are audio, not data files. (A) must extract them as their own files, and the music shim plays them. Missing this breaks the game's music silently.

## Scaling Considerations

This is a per-game tool, so "scale" means the size of one game and the number of targets.

| Scale | Architecture Adjustments |
|-------|--------------------------|
| One game, 32-bit (thotd, ~877k lines of C in the reference) | The unit approach and a per-unit cache are enough. The reference's first optimised build takes tens of minutes, so caching is a must, not an optimisation. |
| Several games, same ISA | Keep the decoder and lifter as they are. Per-game work is the seeds, the shim set and the input format. |
| 64-bit PE (deferred) | Add a second decoder mode and an ABI model for the Windows x64 convention. Guest memory and dispatch stay the same. |

### Scaling Priorities

1. **First bottleneck: LLVM optimisation time.** Bigger units slow the build. Measure per-unit time on the first real lift, then tune the unit size.
2. **Second bottleneck: the dispatch lookup on indirect calls.** Measure it on the playthrough before optimising.

## Anti-Patterns

### Anti-Pattern 1: Lifting to C and relying on the C compiler for optimisation

**What people do:** Emit C and compile it with `-O0` for speed of lifting, then turn on optimisation later.
**Why it's wrong:** The reference's own notes show the cost: unoptimised generated code is "far too slow to play", and the optimised build takes tens of minutes. The project's stated design is LLVM IR, which lets LLVM optimise directly and lets one IR target several backends.
**Do this instead:** Emit `.ll` and run LLVM's `-O2` pipeline from the first build. Keep the IR readable (textual) so it can be diffed.

### Anti-Pattern 2: Fixed guest addresses for the image

**What people do:** Map the image at its preferred base and lift with absolute addresses.
**Why it's wrong:** The reference's Windows build is pinned to 0x00400000, which Wine cannot give it. The fix there is a specific linker and loader arrangement that is fragile.
**Do this instead:** Base-pointer model (Pattern 2).

### Anti-Pattern 3: Analysis that mutates during lifting

**What people do:** The lifter discovers a missing function or a jump table and patches the function list in place.
**Why it's wrong:** The output then depends on the order of lifting, and incremental builds become unreliable.
**Do this instead:** The lifter reports "unresolved" sites. Those go into the seeds list or the analysis input. The next analysis run is a separate step.

### Anti-Pattern 4: Letting the runtime call guest code directly

**What people do:** A shim calls a guest function by casting a guest address to a C function pointer.
**Why it's wrong:** The ABI may differ (Watcom's register-based convention, stdcall cleanup), and the call bypasses the dispatch table, so a missing target fails silently.
**Do this instead:** Callbacks go through the dispatch table, using the ABI the analysis recorded for that function.

### Anti-Pattern 5: Hand-written shim per game call site

**What people do:** Add a shim when a game crashes, with no list of what is missing.
**Why it's wrong:** The gaps stay hidden until a stage hits them.
**Do this instead:** Generate the shim table from the import list (Pattern 4). Every import is listed, and each one is either implemented or stubbed with a name.

### Anti-Pattern 6: Committing or caching game-derived output in the repo

**What people do:** Commit generated `.ll` or `.c` output, or the extracted data.
**Why it's wrong:** The generated output is derived from the game, and this project rules out distributing game files. The reference keeps its generated `src/recomp/gen/` out of git for the same reason.
**Do this instead:** Put generated output in a gitignored build directory, and say so in the README.

## Integration Points

### External Services and Platform APIs

| Service / API | Integration Pattern | Notes |
|---------------|---------------------|-------|
| LLVM (via clang / zig cc / llc) | Tool writes `.ll`; the toolchain compiles it per target triple | Check that zig's cc accepts `.ll` input for the chosen zig version before relying on it. This was not tested in this pass. Fall back to calling `clang` directly if not. |
| SDL2 (Linux, Android) | Runtime backend only | Same role as in thotd-recomp. |
| Win32 / DirectX (Windows) | Runtime backend calls the real APIs for the shim set | Windows build of the guest can run as a 64-bit host with the base-pointer model. |
| Android NDK / Gradle | `android/` project consumes the runtime static library and the assets | Packaging is a separate stage (I/K). |
| Game files (user-supplied) | Read only through A; never copied into the repo | Output goes to a gitignored build directory. |

### Internal Boundaries

| Boundary | Communication | Notes |
|----------|---------------|-------|
| A (VFS) ↔ B, K | Path + bytes API | B and K never see the container format. |
| B (PE) ↔ C (decoder) | Module model exposes the code ranges | C never reads headers, only bytes at addresses. |
| C ↔ D (analysis) | Decoded instructions keyed by address | D owns the decode cache. |
| D ↔ E (lifter) | Read-only Program | Lifter never mutates the Program (Anti-Pattern 3). |
| E ↔ F (emit) | IR per function | F owns naming and grouping. |
| F ↔ H (runtime) | Generated tables: dispatch, shim ids, guest image layout | This interface must be versioned. It is the most likely source of build breakage. |
| H ↔ lifted code | Guest memory base, dispatch call, shim call, landing pad | Keep it to a short C header that the generated code includes. |
| H ↔ platform backend | Platform-neutral interface (video, audio, input, file) | Same split as thotd-recomp's `common/` and per-platform folders. |

## Suggested Build Order

Dependencies, from the bottom of the diagram up. Each item is a candidate phase or sub-phase for the roadmap.

1. **A. Input / VFS (folder, then ZIP, ISO, cue/bin), with CDDA extraction.** No dependencies. Testable on the user's own files. Gives every later stage its input.
2. **B. PE parser.** Depends on A. Testable on the game's exe: section table, import list, relocations. The import list is the first real output and it drives step 5.
3. **C. x86 decoder, with an instruction histogram of the game.** Depends only on bytes. Can run in parallel with step 2. Test against objdump on the exe. The histogram tells you which x87, MMX and SSE forms must be lifted.
4. **D. Analysis: seeds, CFG, functions, indirect sites.** Depends on 2 and 3. Expect to iterate here for a long time. The reference's seed list exists because scanning alone misses functions.
5. **Import map and shim manifest (part of D/F).** Depends on 2. Needed before the runtime can link. Can be built right after step 2.
6. **Runtime skeleton (H, common + Linux): guest memory, entry call, dispatch, a stub shim that logs and aborts.** Depends on the manifest format from 5, not on the lifter. Can start in parallel with 4.
7. **E. IR lifter, starting with the integer subset, then flags, then x87, then SEH and setjmp pads.** Depends on 4 and the ABI model in D. Test each instruction group by running the IR against a CPU state.
8. **F. IR emit, units, manifest, incremental cache.** Depends on 7. The cache design should be fixed before the first full build, not added later.
9. **G + I. Linux codegen and link. First run of the game to the first Win32 call.** Depends on 6, 8.
10. **Shim growth (H, Linux): fill in the imports the game actually uses, in the order the logged stubs report them.** Depends on 9. This is the long tail, and it is where the first milestone (full playthrough) is decided.
11. **K. Asset packaging for the Linux folder layout, then CDDA playback.** Can start after 1. Needed before the playthrough.
12. **Differential harness (test/diff).** Depends on 9. Frame dumps from the thotd-recomp build give a reference. Build it before the playthrough, not after.
13. **Windows target (G, I, H-windows backend).** Depends on 10 being stable on Linux.
14. **Android target (I, android/, H-android).** Depends on 10 and on the asset packager from 11.

**Why this order:**
- Input and PE parsing first, because every other stage needs the bytes and the import list, and both are checkable without generated code.
- Decoder before analysis, because analysis cannot be tested without it, and the histogram it produces decides how big the lifter's first milestone is.
- Runtime skeleton before the full lifter, so the first lifted function can run as soon as it exists, and missing imports show up as log lines rather than as a blocked build.
- Linux before Windows and Android, which matches the project's stated sequencing. The only Windows-specific risk, the image base, disappears with the base-pointer model in step 7, so it does not need to be solved first.

## Research Flags for Phases

- **Analysis (step 4):** Likely needs deeper research during planning. Jump tables, indirect calls through data, and functions reached only through data pointers are where the reference needed a hand-made seed list. Plan a measurable target: the fraction of indirect sites resolved statically.
- **Lifter flags and x87 (step 7):** Likely needs deeper research. Lazy vs eager flag evaluation is a real choice. Measure the cost on the first hot loop. The x87 stack model needs its own design note.
- **ABI model (step 4 and 7):** Watcom C defaults to a register-based calling convention on 386 targets, so the lifter must not assume cdecl or stdcall everywhere. Confirm this from the game's actual call sites, and check how the reference's lifter already handles it before designing the model. Flag as needing verification.
- **SEH and setjmp (step 7):** Likely needs deeper research. The reference has a working Watcom setjmp path (it patches the longjmp and adds landing pads). A general SEH model for guest code is not something it covers in the notes read here.
- **DirectX / DirectDraw shim (step 10):** Likely needs deeper research for the Linux backend. The surface is large and its semantics (surface locking, palettes, page flipping) are not in the reference's README.
- **Distribution formats (step 1):** Standard patterns. Unlikely to need research beyond the ISO 9660 and cue-sheet specs. The CDDA extraction detail (which track is audio, pregap handling) should be checked against the user's own `.cue`.
- **Android packaging (step 14):** Standard patterns, reference-driven. Unlikely to need research.
- **Build caching (step 8):** Standard patterns. Unlikely to need research.

## Gaps and Open Questions

- Not verified in this pass: the exact behaviour of `zig cc` or zig's LLVM with textual `.ll` input at the zig version the project pins. Spike this before committing to textual IR (step 8).
- Not verified: how the reference's lifter treats the Watcom register calling convention and x87. The lifter code was only skimmed.
- Not verified: how other static recompilers (N64Recomp, XenonRecomp, rexglue, the recomp-kit fork) structure their analysis and indirect-jump handling. They are listed in PROJECT.md as references. Their designs were not re-read here, so no claim about them is made in this file.
- The decision between textual `.ll` and bitcode, and whether units are address-ordered or call-graph-ordered, should be settled with a measurement on the first full lift.

---
*Architecture research for: static recompilation toolchain (32-bit x86 PE to LLVM IR)*
*Researched: 2026-12-15*
