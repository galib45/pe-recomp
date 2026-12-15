# Project Research Summary

**Project:** pe-recomp
**Domain:** Static recompilation of 32-bit x86 Windows (PE) programs to LLVM IR, then to native Linux, Windows and Android builds. Tool written in Zig; host runtime in C.
**First target:** *The House of the Dead* (1998, Watcom C, Win32, DirectDraw/DirectSound/DirectInput), with `thotd-recomp` as the comparison baseline.
**Researched:** 2026-12-15
**Confidence:** MEDIUM overall (HIGH for toolchain versions and the IR-to-native path; MEDIUM for decoder, host-library and analysis choices)

## Executive Summary

pe-recomp is an ahead-of-time translator: it reads a user-supplied Win32 game (disc image, ISO, zip or folder), decodes its 32-bit x86 code, and lifts it to textual LLVM IR. LLVM then produces native code per target, and a fixed C runtime supplies the Win32 and DirectX shims. The reference projects (pcrecomp, recomp-kit, xboxrecomp, n64recomp, rexglue) all emit C, and none lifts x86-32 PE to LLVM IR, so the IR decision is this project's main differentiator and has no direct precedent to check against. The closest working reference is `thotd-recomp`, which lifts the same game through a Python lifter that uses pcrecomp. It is the baseline for frame-level comparison.

The recommended approach: a Zig tool split into one stage per directory (VFS, PE parser, Zydis-based decoder, analysis, lifter, IR emit, packager), emitting deterministic `.ll` units, compiled with `zig cc` (Zig 0.17.1, bundled Clang/LLVM 22.1.8) for every target. Guest memory is a base-pointer model (`base + addr`), not a fixed mapping at `0x00400000`. Indirect control flow goes through one dispatch table, and imports become generated shim ids. Unknown instructions, imports and indirect targets fail loudly and are counted; they are never silently turned into `nop` or `return 0`. The first milestone is a recorded, deterministic full playthrough on Linux. Windows and Android come after that, and 64-bit guests are deferred.

The main risks are silent wrong behaviour rather than crashes: indirect targets and data-in-code missed by the static walk; flag and integer semantics that become LLVM undefined behaviour (`nsw`, shift counts, `idiv` traps); x87 precision drift; the TEB/`fs:` model and SEH; and "runs" being mistaken for "works". Each has a named prevention step and a phase in the roadmap below. The project also has to settle several policy decisions in Phase 1 (x87 precision policy, self-modifying-code policy, guest memory layout, calling-convention model) before the lifter is written. Changing these later is expensive.

## Key Findings

### Recommended Stack

Pin Zig 0.17.1 and let it do everything: the tool, the `build.zig` build, the Zydis C build, the runtime, and codegen via `zig cc -c -O2 foo.ll`. Zig 0.17.1 accepts textual `.ll`, which keeps LLVM C API linkage out of the tool. The bundled Clang (22.1.8) is the only codegen compiler; the system Clang 23.1.5 is a version mismatch and must not be mixed into the pipeline. The lifted IR must not contain a `target triple` line, so that `zig cc` sets it per target.

**Core technologies:**
- **Zig 0.17.1**: the tool, build driver, and cross C compiler. Shared with `thotd-recomp`, and cross-compiles to Linux, Windows and Android from one host.
- **LLVM/Clang 22.1.8 (bundled in Zig)**: codegen via `zig cc -c`. Avoids version drift.
- **Textual LLVM IR (`.ll`)**: lift output. Readable, diffable, and no link dependency on LLVM.
- **Zydis 4.1.1 + Zycore ≥ 1.5.0**: 32-bit x86 decoding, vendored as C source. Operand, implicit-register and flag-effect data is what the lifter needs.
- **C11 host runtime**: Win32, DirectX-shaped and host-service shims. Built with the same `zig cc`.
- **SDL 3.4.22**: window, input, audio and framebuffer blit on Linux (and later Windows/Android). The 640x480 software framebuffer needs only the SDL renderer. *Conflict:* ARCHITECTURE.md's runtime layout names an SDL2 backend. See Gaps.

**Supporting libraries and tools:**
- **Capstone 5.0.9**: test oracle for the decoder only. Never linked into the product. Do not use 6.0.0-Alpha.
- **Android NDK r30** (fallback 27.2.12479018, the version `thotd-recomp` has proven): Android milestone only.
- **Gradle/CMake**: Android packaging only.
- **stb_image_write**: PNG frame dumps for comparison with `thotd-recomp`.

**Do not use:** mcsema (archived, 2022), Capstone 6.0.0-Alpha in product code, the LLVM C API in the tool, system clang for codegen, SDL2 for new host code (unless the Android path needs it), `x86-windows` as a host target (obsolescent), Wine as a test environment, a Python lifter in the critical path, or any code copied from reference projects.

### Expected Features

**Must have (table stakes), milestone 1:**
- PE parser including `SizeOfRawData` fallback for Watcom sections and delay-load imports (TS-1)
- Function discovery from entry, exports, seeds and relocations; jump-table recovery; checked-in seed list (TS-2)
- x86-32 decoder and lifter covering integer, flags, string ops, x87, and the SSE/MMX forms the game uses (TS-3)
- Watcom and SEH exception-frame handling (TS-4)
- Indirect-call dispatch by guest address, with a loud failure on unknown targets (TS-5)
- Guest memory model and TEB (TS-6)
- Import shims for the game's used import set, plus DirectDraw/DirectSound/DirectInput surfaces (TS-7)
- Auto-stub for unimplemented imports with correct stdcall purge and a loud log line (TS-8)
- Unimplemented-instruction trap, counted in the build report (TS-9)
- Crash and trace reporting, with a call-trace build flag (TS-10)
- Windowed and fullscreen video; audio for DirectSound-style buffers; keyboard and mouse with grab, including the light gun via mouse (TS-11, TS-12, TS-13)
- User-supplied input, never committed; identified by hash (TS-15)
- No-CD binary patch declared as data and checked byte-for-byte against the original (TS-16)
- Per-game config file (TS-17); build driver with optimised default (TS-18)
- Split output into many translation units (TS-19); deterministic, byte-identical output (TS-20)
- Reproducible build from a clean checkout with pinned toolchain (TS-21)
- Settings persistence with a documented reset path (TS-14)

**Should have (differentiators):**
- **[M1]** LLVM IR output (D-1): no reference does this for x86-32 PE; it is what lets one IR target three platforms
- **[M1]** Per-function differential oracle against Unicorn, on a sample rather than the full image (D-2)
- **[M1]** Comparison against `thotd-recomp` frame dumps and function diffs, after determinism and replay exist (D-3)
- **[M1]** Deterministic replay with a virtual clock that wraps `timeGetTime`, `GetTickCount` and `timeSetEvent` at the import layer (D-4)
- **[M1]** Host abstraction seam (`os.h`-style), built now even though only Linux is used (D-7)
- **[M1]** Lifter coverage report: unknown instructions, unresolved imports, unresolved indirect calls, function count (D-11)
- Cache by input hash, idempotent stages (D-5). Add after the lift is stable.
- Override seam for hooks and patches, designed now and not implemented (D-10)

**Defer (v2+ / later milestones):**
- Native re-rendering at 2x to 4x (D-6); scaling modes beyond the basics (D-9)
- Second host for Windows native32-style forwarding (D-8); Windows and Android targets
- Packaging per platform (D-15); the Android APK is the first to need this decision
- Launcher UI (D-14): CLI pipeline first
- Shader and texture pipeline (D-16): not needed for this game
- Symbol recovery from MAP/PDB/Ghidra (D-12): optional; check whether the game ships a MAP file
- Mods and hooks beyond the seam (D-10)

**Anti-features (deliberately not built):**
- Runtime interpreter or JIT fallback for missed code. Fail loudly instead.
- Shipping game bytes, lifted C or LLVM IR in the repo or in an APK.
- Hand-editing generated output. Use config, patches and the override layer.
- Ghidra or IDA as a required dependency. Keep them optional.
- Python in the critical path.
- Wine as a runtime or test target.
- DirectX 8/9/10+ shader translation for this milestone.
- Multiplayer networking, packing and DRM support (SafeDisc, SecuROM, Steam stub). Detect and stop with a clear message.
- 64-bit PE in milestone 1. Keep the decoder and lifter free of hard-coded 32-bit assumptions anyway.
- A GUI launcher before the CLI pipeline finishes a playthrough.
- Claiming "playable" without a recorded full run.

### Architecture Approach

The build-time pipeline is one-way and typed: user input → VFS → exe bytes → PE Module → instructions → Program (functions, CFG, jump tables, indirect sites, ABI, import call sites) → per-function IR → `.ll` units plus manifest (dispatch table, shim table, image layout) → objects per target → executable or APK. The runtime (H) is a fixed C library compiled per target. The tool generates only the shim table and the dispatch table for it. Lifted code calls into the runtime through a short, versioned C header: guest memory base, dispatch call, shim call, and landing pad. Each stage reads only the previous stage's product. The lifter never mutates the Program; unresolved sites go into a seeds list or analysis input, and the next analysis run is a separate step.

**Major components:**
1. **A. VFS / input** — one read-only namespace over cue/bin (2352-byte sectors, Mode 1 at offset 16, Mode 2 Form 1 at offset 24), ISO 9660 (and Joliet), zip, and folder; CDDA track extraction.
2. **B. PE parser** — headers, sections, imports (by DLL and name/ordinal), relocations, TLS, exports, resources. Pure data; no decoding.
3. **C. x86 decoder** — Zydis-backed; also the disassembler for debugging and the instruction histogram that sizes the lifter's x87/SSE/MMX work.
4. **D. Analysis** — seeds, recursive-descent CFG, function bounds, jump tables, indirect-site classification, ABI/calling-convention recovery, import call sites.
5. **E. IR lifter** — instruction semantics to LLVM IR, flags, x87 stack, SEH/setjmp pads, guest memory access.
6. **F. IR emit + manifest** — `.ll` units with stable names, content hashes, deterministic ordering.
7. **G. Codegen** — `zig cc -c -O2` per target. Never hand-written.
8. **H. Runtime** — guest memory, dispatch, SEH, callbacks, shims per DLL family, per-platform backends.
9. **I/K. Link, package, asset placement** — ELF/PE/APK; folder copy or APK bundle for data and CDDA audio.

**Key patterns:**
- Guest memory is a base pointer; guest addresses are `i32` values with the base added at load/store time. This removes the Windows `0x00400000` constraint (Wine always takes `0x00332000`–`0x00430000`).
- Indirect transfers go through one dispatch table keyed by guest address. Unknown targets stop the program and print the address.
- Shims are generated from the import table, not written by hand per call site. Missing implementations get a logging stub, and the build reports the gap.
- Code is grouped into fixed-size, address-ordered units with stable names and content hashes, so incremental rebuilds work from the start.
- Callbacks into the guest go through the dispatch table with the recovered ABI; a shim never casts a guest address to a C function pointer.
- Generated output stays out of git (gitignored work directories).

**Suggested build order** (dependencies, bottom up):
1. VFS with folder, then ZIP, ISO, cue/bin, plus CDDA extraction.
2. PE parser (imports and relocations drive the next steps).
3. Decoder with instruction histogram (can run in parallel with 2).
4. Analysis: seeds, CFG, functions, indirect sites.
5. Import map and shim manifest (can start right after 2).
6. Runtime skeleton: guest memory, entry call, dispatch, logging-and-aborting stub (can start in parallel with 4).
7. Lifter: integer subset, then flags, then x87, then SEH/setjmp.
8. IR emit, units, manifest, incremental cache (design the cache before the first full build).
9. Linux codegen and link; first run to the first Win32 call.
10. Shim growth in the order the logged stubs report. This is the long tail where milestone 1 is decided.
11. Asset packaging for the Linux folder layout; CDDA playback.
12. Differential harness against `thotd-recomp` frame dumps. Build before the playthrough, not after.
13. Windows target. 14. Android target.

### Critical Pitfalls

1. **Indirect control flow the lifter silently gets wrong.** Function pointers, vtables and computed jumps reach code the static walk never sees; the usual symptom is one screen crashing after it is opened. *Prevention:* seed discovery from `HIGHLOW` relocations into `.text`, pattern-recovered jump tables recorded as explicit artifacts with entry counts, a diagnostic trap (never `unreachable` or `nop`) for unknown targets, and a reviewable seed file with provenance. *Phase:* P2 discovery, diagnostics in P3.

2. **Data inside `.text` decoded as instructions.** Watcom places jump tables and constant pools in code. *Prevention:* data ranges from relocation runs (at least 32 entries at a constant stride, as `thotd-recomp` uses), import thunks (`FF 25`) treated as their own kind of entry, linear sweep only as a tagged candidate source. *Phase:* P2.

3. **Self-modifying code and undocumented pre-lift patches.** *Prevention:* decide the SMC policy in P0 (unsupported unless listed and tested). Store the no-CD patch as an exact diff (offset, old bytes, new bytes) applied to the user's original, with every other byte verified. The `thotd-recomp` notes show two differing bytes; the tool should fail if the diff is larger. *Phase:* P0 policy, P2 detection.

4. **Integer and flag semantics that become LLVM undefined behaviour.** Never emit `nsw`/`nuw`/`nnan`/`ninf`/`exact` for guest arithmetic (enforce with a grep test). Mask shift counts with `& 31`, preserve flags on a zero count. Route `div`/`idiv` through a helper that raises a guest `#DE` on zero and `INT_MIN/-1`. Keep a per-instruction corpus of edge-case operands, compared against an oracle. *Phase:* P3, corpus in P5.

5. **Aliasing and optimiser assumptions about guest memory.** *Prevention:* guest memory as `i8` base with `align 1` typed loads and stores; no `noalias` on the guest base; no TBAA on guest accesses; guest memory treated as escaped across every host call. Build the runtime with `-fno-strict-aliasing` until replay passes at optimised level. *Phase:* P3, P4.

6. **x87 extended precision, rounding and conversions.** Watcom code uses 80-bit x87 registers, control-word rounding and truncation through `fldcw`, and `fcom` NaN status bits. *Prevention:* choose and write down the FP policy in P0 (64-bit doubles with stated drift, `long double`, or software 80-bit). Honour the guest control word. Use `-ffp-contract=off`, since arm64 always fuses FMA. Match the x86 integer-indefinite result (`0x80000000`) for out-of-range conversions rather than the host's saturating result. Do not use host `sin`/`cos`/`fprem`. *Phase:* P3, P5, P7.

7. **SEH, TEB and `fs:`.** *Prevention:* the guest TEB is a region of guest memory and `fs:`-relative accesses are lowered to loads from it. Never map guest `fs` to the host `%fs`. Keep TEB stack bounds valid for the life of the thread. Set and record guest stack sizes (`thotd-recomp` used 256 KB for the main thread and 16 MB for the game thread). *Phase:* P3, P4, P6.

8. **Calling conventions and callbacks.** Watcom defaults to register-based calls, `stdcall` is used for Win32, and callbacks enter guest code from the host. *Prevention:* record a convention per function and per indirect call site, verified against the binary and its callers. Test each callback with its real argument layout and check that `ebx`, `esi`, `edi` and `ebp` are preserved. *Phase:* P3, P4.

9. **Silent stubs.** Unresolved imports returning 0 hide the failure far from the cause. *Prevention:* bind all imports at load time and make "0 unresolved" a build gate. A missing import fails on its first call with its name. Treat the IAT as writable data. Produce a per-import call-count coverage report each build. *Phase:* P2, P4, P5.

10. **Guest address space collisions.** Host mappings can collide with the guest region, and `MAP_32BIT` is x86-64 only. *Prevention:* one base-plus-offset translation used everywhere; `MAP_FIXED_NOREPLACE` with a loud failure (never `MAP_FIXED`); image base as a build parameter. Note the STACK/ARCHITECTURE disagreement in Gaps. *Phase:* P4, P6, P7.

11. **"It runs" is not "it works".** The reference's own notes say no one has finished a playthrough. *Prevention:* define the acceptance test before P4: a scripted, deterministic replay covering every stage and the end screen, with recorded frame hashes. Mark each feature "run", "compiled" or "not run". *Phase:* P0 rule, P5.

Also tracked: silent fallbacks (P12), timing and the virtual clock (P13), DirectDraw pitch and surface-lost handling (P14), shim scope creep (P15), a single audio device for DirectSound plus CD music (P16), input state models (P17), wrong-input detection by hash (P18), zip/ISO/cue malformed input (P19), copyright and no game data in artifacts (P20), reproducibility (P21), and sanitizer and optimiser defaults (P23). Full mapping is in PITFALLS.md.

## Implications for Roadmap

Proposed phase structure, following PITFALLS.md's P0–P8 keys and ARCHITECTURE.md's build order. Milestone 1 is a recorded Linux playthrough of *The House of the Dead*. Phases 1–8 produce that. Phase 9 is verification. Windows and Android come after it.

### Phase 1: Foundations and policy
**Rationale:** Several decisions are hard to change later and must be made before any lifter code: x87 precision policy, SMC policy, guest memory layout (base pointer), calling-convention model (global registers vs explicit CPU struct), the fallback-count rule, the determinism rules, the acceptance-test definition, the licence, and the copyright gate. Also pin Zig 0.17.1 and vendor Zydis/Zycore and SDL3.
**Delivers:** Repo layout (`tool/`, `runtime/`, `test/`), `.gitignore` for game-derived output, a licence file, pinned toolchain, written policy documents, and two spikes: `zig cc -c` on a `.ll` file with the real flags, and Zydis 32-bit decoding of one function.
**Addresses:** TS-15, TS-21, D-7, D-2 plan, D-4 plan; the policies that other phases depend on.
**Avoids:** Pitfalls 3, 6, 12, 20, 21, 22, 23 (policy part).

### Phase 2: Input ingest (VFS)
**Rationale:** Every later stage needs the bytes, and this is the only stage that knows about container formats. Testable on the user's own files.
**Delivers:** One VFS with folder, ZIP, ISO (ISO 9660 and Joliet), and cue/bin readers; case-insensitive lookup; CDDA extraction; identification of the input by hash and entry point; rejection of unknown inputs unless confirmed.
**Addresses:** TS-15, the input part of TS-16 (patch input), CDDA from K.
**Avoids:** Pitfalls 18, 19 (zip-slip, size caps, sector modes, case mismatch).

### Phase 3: PE parsing and decoding
**Rationale:** The import list and the instruction histogram are the first real outputs, and both set the scope of the next phases. Can run in parallel where dependencies allow.
**Delivers:** PE parser (sections with `SizeOfRawData` fallback, imports including delay-load, relocations, TLS, exports); Zydis-based decoder; instruction histogram of the game; import map; the no-CD diff applied and verified against the original bytes.
**Addresses:** TS-1, TS-3 (scope sizing), TS-16, the import part of TS-7.
**Avoids:** Pitfalls 3 (detection), 9 (binding), 2 (data ranges from relocation runs).

### Phase 4: Code discovery and analysis
**Rationale:** Lifting is only as good as the function list. Expect this phase to iterate for a long time. The output (`Program`) is read-only for the lifter.
**Delivers:** Seeds from entry, exports, relocations and a checked-in seed file with provenance; recursive-descent CFG; jump-table recovery with recorded entry counts; indirect-site classification with a target count; ABI recovery per function; import call-site map. Measurable target: fraction of indirect sites resolved statically.
**Addresses:** TS-2, TS-5 (sites), the ABI model.
**Avoids:** Pitfalls 1, 2, 8 (recovery part).

### Phase 5: Runtime skeleton and guest environment
**Rationale:** Can start in parallel with Phase 4, since it depends only on the manifest format. Gives every later step a way to run code and to see missing imports as log lines instead of blocked builds.
**Delivers:** Guest memory allocated and mapped with `MAP_FIXED_NOREPLACE`; guest TEB as guest memory; entry call; dispatch table; generated shim table; logging-and-aborting stub for missing imports; virtual clock for all time sources; host seam (`os.h`-style) with the Linux implementation only; stack sizes written down.
**Addresses:** TS-6, TS-8, D-4 (clock), D-7, the stub part of TS-7.
**Avoids:** Pitfalls 7, 9, 10, 13.

### Phase 6: IR lifter
**Rationale:** Depends on the analysis output and the ABI model. Lift in stages, testing each group against the oracle before adding the next.
**Delivers:** Integer subset, then flags (eager or lazy, decided by measurement), then x87 with the policy from Phase 1, then SEH/setjmp pads. Per-instruction corpus run against an oracle (Unicorn, on a sample). Grep test that no `nsw`/`nuw` appears in output. Diagnostic trap for unsupported instructions, counted.
**Addresses:** TS-3, TS-4, TS-9, D-2, D-11.
**Avoids:** Pitfalls 4, 5, 6, 7 (lowering), 8 (callbacks), 12.

### Phase 7: IR emit, units, build driver, determinism
**Rationale:** Depends on the lifter. The cache design must be fixed before the first full build, not added later.
**Delivers:** `.ll` units grouped by address with stable names and content hashes; manifest with versioned dispatch and shim tables; deterministic output (sorted maps, no timestamps or host paths); atomic write and promotion from scratch; `zig cc` codegen per target with `-O2` as default; the coverage report; a byte-compare test for two runs on the same input.
**Addresses:** TS-18, TS-19, TS-20, D-5 (design only), D-11.
**Avoids:** Pitfalls 21, 12 (fallback gate), 23.

### Phase 8: Linux playthrough runtime (shim growth)
**Rationale:** This is the long tail, and where milestone 1 is decided. Shims are filled in the order the logged stubs report them, not guessed.
**Delivers:** Video (windowed and fullscreen, honouring `lPitch`, surface-lost path); audio (one device, one mixer for DirectSound and CD music); input (keyboard, mouse with grab and relative motion, the light gun, DirectInput's state model); file I/O on the VFS; settings persistence with a reset path; crash reporting; game-specific hotkeys. Per-method call counts kept in the repo; unused methods removed.
**Addresses:** TS-7, TS-10, TS-11, TS-12, TS-13, TS-14, D-9 (overlay only).
**Avoids:** Pitfalls 14, 15, 16, 17.

### Phase 9: Verification and milestone 1 acceptance
**Rationale:** Without this, nothing is "done". The replay is the proof, not a claim.
**Delivers:** Scripted deterministic replay covering every stage and the end screen; recorded frame hashes; differential harness against `thotd-recomp` frame dumps and function-level diffs; check that two identical replays give identical hashes; check that `-O0` and release replays match; per-feature status (run / compiled / not run).
**Addresses:** D-3, D-4, TS-20.
**Avoids:** Pitfalls 13, 22, and the release-only failures in 4, 5, 23.

### Later milestones
- **Windows target (P6):** native `VirtualAlloc` at `0x00400000` as a documented constraint; separate Windows host; test on real Windows, with Wine results reported separately.
- **Android target (P7):** arm64-v8a and x86_64; `PT_LOAD` aligned to 16 KB; user imports the disc at run time, nothing packed into the APK; physical arm64 test before release; FP contraction and `char` signedness verified.
- **64-bit guests (P8):** deferred; keep the decoder and lifter free of 32-bit assumptions.

### Phase Ordering Rationale
- Input and PE parsing come first because every later stage needs the bytes and the import list, and both are checkable without generated code.
- Decoder comes before analysis, because the histogram determines how big the lifter's first milestone is.
- The runtime skeleton comes before the full lifter, so the first lifted function can run as soon as it exists and missing imports show up as log lines.
- Policy decisions sit in Phase 1 because the x87 policy, memory layout and calling-convention model are expensive to change once the lifter exists.
- Verification is a phase of its own, but the replay and virtual clock are designed in Phase 5, since they constrain the runtime.
- Windows and Android wait until the Linux playthrough passes, which matches the project's stated sequencing. The image-base risk on Windows disappears with the base-pointer model.

### Research Flags

Phases likely needing deeper research during planning (`/gsd-plan-phase --research-phase`):
- **Phase 4 (Analysis):** jump tables, indirect calls through data, and functions reached only through data pointers are where `thotd-recomp` needed hand-made seeds. The Watcom register calling-convention default must be confirmed from the game's own call sites. Plan a measurable target for resolved indirect sites.
- **Phase 6 (Lifter):** lazy vs eager flags is a real trade-off; measure on the first hot loop. The x87 stack model needs its own design note. SEH and setjmp handling for guest code is only partly covered by the reference.
- **Phase 8 (DirectDraw/DirectSound/DirectInput shims):** surface locking, palettes, page flipping and the input state models are not in the reference's README. Needs source-level research before implementation.
- **Phase 1 (spike, not a research phase):** `zig cc` with real flags on textual `.ll`; Zydis 32-bit decoding; Zig 0.17.1 with NDK r30 (for the Android milestone).

Phases with standard patterns (skip research-phase):
- **Phase 2 (VFS):** ISO 9660, Joliet, cue sheets and zip are well specified. Use the detailed pitfalls list as the test plan.
- **Phase 7 (IR emit, units, build driver):** standard patterns. The cache design is the only open item.
- **Phase 9 (verification):** the approach is set by the reference and the project; only the replay format is project-specific.
- **Android packaging (later):** standard Gradle/CMake with SDL3's template; needs verification of SDL3 Android but not a research phase.

## Confidence Assessment

| Area | Confidence | Notes |
|------|------------|-------|
| Stack | HIGH for versions; MEDIUM for choices | Versions verified against official release pages and a local probe (`zig cc -c add.ll` works). Zydis 32-bit mode behaviour, SDL3 Android, and Zig + NDK r30 are not tested. |
| Features | MEDIUM | Feature lists for pcrecomp and `thotd-recomp` read from local source docs (HIGH). Other references read from public READMEs or search summaries only (MEDIUM). recomp-kit is ambiguous and was not cloned. |
| Architecture | MEDIUM | HIGH for the component breakdown and PE/x86 concerns. MEDIUM for build order. LOW for claims about other recompilers, which were not re-checked. |
| Pitfalls | MEDIUM | Items marked **[observed]** come from the `thotd-recomp` notes and code (HIGH for what was seen). Items marked **[general]** come from x86, PE, LLVM and platform knowledge and were not re-verified. |

**Overall confidence:** MEDIUM. The toolchain path is well verified. The architecture is sound, but several key behaviours (decoder mode, textual IR at the pinned version, the Watcom ABI, x87, SEH) need small spikes before the roadmap commits to them.

### Gaps to Address

- **SDL3 vs SDL2 for the Linux backend:** STACK.md recommends SDL 3.4.22 for new host code. ARCHITECTURE.md's runtime layout names an SDL2 backend, and `thotd-recomp` uses SDL2. Decide in Phase 1. Recommendation: SDL3 for Linux, with SDL2 kept only for Android until SDL3's Android path is verified.
- **Guest image placement on Linux:** STACK.md says to reserve `0x00400000` with `mmap` (`MAP_FIXED_NOREPLACE`) as the existing project does. ARCHITECTURE.md and PITFALLS.md recommend a base-pointer model that does not depend on that address. Both can coexist (base-pointer in the IR, fixed mapping as an optimisation), but the roadmapper must pick one as the contract. Recommendation: base-pointer as the contract, since it removes the Windows and 64-bit constraints.
- **`zig cc` with textual `.ll` at the pinned version:** verified for one trivial file, not for real lifter output. Spike in Phase 1, and re-run the `.ll` test suite on each Zig upgrade (0.18 moves to LLVM 23).
- **Codegen tooling:** ARCHITECTURE.md mentions `clang`, `zig cc` or `llc`. STACK.md says only Zig's bundled Clang. Recommendation: `zig cc` only, with system tools for debugging.
- **Watcom calling convention:** not confirmed from the game's own call sites. Must be checked in Phase 4 before the ABI model is fixed.
- **Flag evaluation strategy:** lazy vs eager is undecided. Measure on the first hot loop in Phase 6.
- **x87 precision policy:** three options in PITFALLS.md (double, `long double`, software 80-bit). Not decided. Must be decided in Phase 1, since it affects both the lifter and the runtime.
- **Win32 import set and game symbols:** the used import list has not been computed (needs Phase 3). Whether the game ships a MAP or PDB file is unknown (affects D-12).
- **Android storage and packaging:** whether the game goes in the APK or is imported at run time. Policy says import at run time (Pitfall 20); confirm before Phase 7.
- **Fallback-count baseline and acceptance replay:** the committed fallback list and the recorded replay do not exist yet and must be created in Phases 7 and 9.
- **Licence:** the project has none. Pick one in Phase 1. Reference projects are learning-only; pcrecomp is MIT and requires notice retention if any code is ported.

## Sources

### Primary (HIGH confidence)
- https://ziglang.org/download/ and 0.17.0 release notes — Zig 0.17.1 stable, bundled LLVM/Clang 22.1.8, tier list, planned LLVM 23 for 0.18
- https://github.com/llvm/llvm-project/releases — LLVM 22.1.8 and 23.1.7 release dates
- https://github.com/libsdl-org/SDL/releases — SDL 3.4.22 and the SDL2 2.32.10 line
- https://github.com/zyantific/zydis/releases — Zydis v4.1.1, Zycore ≥ 1.5.0
- https://github.com/capstone-engine/capstone/releases — Capstone 5.0.9 stable; 6.0.0-Alpha11 pre-release
- https://github.com/android/ndk/releases — NDK r30
- Local probe (this machine): `zig version` → 0.17.1; `zig cc -c -O2 add.ll` → x86-64 ELF object; `clang --version` → 23.1.5
- `/home/galib/recomp-builds/thotd-recomp/README.md`, `AGENTS.md`, `docs/roadmap.md`, `docs/research/*.md`, `scripts/lifter/*.py`, `third_party/pcrecomp/README.md` — pins, features, observed behaviour
- `/home/galib/recomp-builds/pe-recomp/.planning/PROJECT.md` — requirements and out-of-scope list

### Secondary (MEDIUM confidence)
- https://github.com/lifting-bits/remill — v6.0.1 (2026-04-21); C++ lifter library; fit to be assessed
- https://github.com/N64Recomp/N64Recomp, https://github.com/sp00nznet/xboxrecomp — public READMEs; pipeline and feature claims
- https://github.com/rexglue/rexglue-sdk — README and search summaries only
- veritr1x/recomp-kit — README and search summaries; not cloned

### Tertiary (LOW confidence / needs validation)
- https://github.com/lifting-bits/mcsema — archived; last release 2021 (recorded as "do not use")
- General x86, PE, LLVM, Android and platform knowledge cited in PITFALLS.md marked [general] — not re-verified in this pass (shift masking, `#DE`, `cvttsd2si` indefinite value, x87 control word, `MAP_32BIT`, `MAP_FIXED_NOREPLACE`, 16 KB pages, signed `char`)

---
*Research completed: 2026-12-15*
*Ready for roadmap: yes, with the policy decisions in Phase 1 and the gaps above resolved or scheduled*
