# Feature Landscape: pe-recomp

**Domain:** Static recompilation toolchain: 32-bit x86 Windows (PE) programs lifted to LLVM IR and built as native apps for Linux, Windows and Android
**First target:** *The House of the Dead* (1998, Watcom C, Win32, DirectDraw/DirectSound/DirectInput) via `thotd-recomp`
**Researched:** 2026-12-15
**Overall confidence:** MEDIUM. Feature lists for pcrecomp and thotd-recomp were read from local source docs (HIGH). xboxrecomp, rexglue and N64Recomp were read from their public READMEs (HIGH for what they claim, MEDIUM for how complete). recomp-kit was read from its README and third-party summaries only (MEDIUM). `recomp-kit` is ambiguous: the project's notes mean the veritr1x repo (the one that uses that name for a PE-32 kit); this file treats that one as the reference.

## How to read this file

- **Table stakes:** without these, a user (here: the first milestone's full playthrough) leaves or the project cannot be verified. Every reference has them.
- **Differentiators:** what sets pe-recomp apart. Each is optional for milestone 1 unless marked as required by PROJECT.md.
- **Anti-features:** things to deliberately not build, usually because a reference found them costly or PROJECT.md excludes them.
- **Complexity:** L = days, M = a week or so, H = multi-week, or open-ended. Relative to this project's team size (one maintainer plus AI assistance).
- **Dependencies** are listed per feature and summarized at the end.

No code from any reference is to be copied. These are feature observations for requirements only.

---

## What the references do (feature inventory)

| Project | Target | Output | Notable features | Source read |
|---|---|---|---|---|
| **pcrecomp** (sp00nznet) | 16-bit DOS/Win, 32-bit PE, 64-bit PE | C (global-register and CPU-struct variants) | PE analysis, import census, packer/DRM detection (SafeDisc, SecuROM, UPX, SteamStub), disassembler with function discovery and scoring, lifter with Watcom and exception-frame handling, Unicorn differential tester, `native32` host (forwards imports to real Windows), `win32hle` (implements Win32 on Linux via SDL2: loader, GDI, DirectDraw, DirectSound, Bink, COM, registry), crash report, present module with scaling modes | local: `thotd-recomp/third_party/pcrecomp/README.md` |
| **thotd-recomp** (galib45) | 32-bit PE (this game) | C, via Python lifter that uses pcrecomp | Launcher (CUI) that does disc-image extraction, no-CD patch, lift, build, launch; Linux (SDL2) and Windows (native32) hosts; Android APK; F9 settings panel, F10 overlay, F11 fullscreen, Ctrl+G grab; native re-rendering at 2x to 4x (records polygons, redraws); deterministic replay with virtual clock; frame dumps; one-frame capture; call trace build option | local: `thotd-recomp/README.md`, `AGENTS.md`, `docs/roadmap.md` |
| **xboxrecomp** (sp00nznet) | Original Xbox (x86 XBE) | C | Full pipeline (XBE parse, disasm, function ID, ABI recovery, lift, build); 371 kernel ordinals routed; D3D8 to D3D11 (and OpenGL on POSIX) with shader translation; DirectSound to software mixer; MCPX APU via xemu code; NV2A GPU emulation with pushbuffer executor; input; conformance suite (lifted C vs real CPU under Wine/Docker); Ghidra/IDA naming as optional; `recomp_lookup` dispatch for indirect calls; "stub then implement" bring-up workflow | public README |
| **n64recomp** (N64Recomp) | MIPS N64 | C, one file per function | TOML config (inputs, stubs, skips, per-instruction patches); ELF symbol input (custom metadata planned); relocatable and static overlays via `LOOKUP_FUNC` and `RELOC_*` macros; RSP microcode recompilation; single-file output mode for patching functions at link time; branch delay slot handling; jump-table to switch recovery; tail-call detection | public README |
| **rexglue** (rexglue-sdk) | Xbox 360 (PowerPC XEX) | C++ | `init` / `codegen` CLI; manifest in TOML; `TitleApp` subclass; ABI and jump-table detection; RTTI-vtable detection; runtime stubs and hooks; many community ports (Skate 3, Fable II, Army of Two, etc.) | public README, web search summaries |
| **recomp-kit** (veritr1x) | 32-bit x86 Windows (PE) | C++ (`translate.py` plus Ghidra) | Ghidra headless analysis; `game.toml` + `globals.toml` per game; kernel32/user32/gdi32/winmm/etc. shims; DirectDraw, D3D up to 7, DirectSound, DirectInput, QMixer shims; SDL3 host; Metal, Vulkan and fake GPU backends; Lua 5.4 mod runtime with capture instruments; Unicorn oracle; cache keyed by input hash, every stage idempotent; installer-to-game extraction; auto-stub generator; packaging for macOS, iOS, Android, Linux, Windows; web launcher | README + search summaries (no clone) |

---

## Table Stakes

Features every reference has, or that the first milestone cannot succeed without.

| # | Feature | Why expected | Complexity | Notes |
|---|---|---|---|---|
| TS-1 | **PE parser**: headers, sections (`VirtualSize` vs `SizeOfRawData` handling), imports, exports, relocations, TLS, **delay-load imports** | All references. thotd's Watcom sections need the `SizeOfRawData` fallback (see `watcom_sections.c`) | M | pcrecomp's `pe_analyze` and `delay_imports` show the scope. Delay imports are easy to miss and show up as missing stubs at runtime |
| TS-2 | **Function discovery**: recursive descent from entry point, exports and seeds; jump-table recovery; a catalog file | Lifting is only as good as the function list. Every reference has a discovery step; pcrecomp scores its catalog against linker maps/PDBs | H | Expect gaps in a 1998 Watcom binary (data in code, switch tables). Support a seed list checked into the project's config, not inside generated code |
| TS-3 | **x86-32 decoder and lifter** covering the game's instruction set: integer, flags (lazy or explicit), string ops, **x87 FPU**, SSE if present, segment prefixes (minimal) | All references. xboxrecomp notes x87 and SSE forms "cluster" the unsupported instructions | H | The project lifts to LLVM IR, not C. Every reference emits C. That changes what "lifted" means (see the differentiator notes) |
| TS-4 | **Watcom and SEH exception frames**: prolog/epilog and `__SEH_prolog` style frame handling | thotd's lifter needs it (roadmap, step 2). xboxrecomp has `__SEH_prolog` detection per title | M | Missing this crashes the game on first exception-using path. Test against the game, not only synthetic snippets |
| TS-5 | **Indirect call dispatch**: runtime lookup from guest address to native function, used for function pointers, vtables and callbacks | Every reference handles this. xboxrecomp calls it "the hardest 10%". n64recomp uses `LOOKUP_FUNC`. pcrecomp has dispatch in `recomp32` | M to H | Needs a complete table or a fail-loud path. Silent fallthrough is the usual failure mode |
| TS-6 | **Guest memory model**: the image at its preferred base (0x00400000 for thotd), stack, heap, pointer translation; or a fixed-size guest arena | All references. thotd on Windows needs the image not to move (native32 and Wine notes) | M | Linux (win32hle) has more freedom than Windows (native32). Decide the arena layout once, early: it is hard to change later |
| TS-7 | **Win32 import shims** for the game's imports: kernel32, user32, gdi32, winmm (`timeGetTime`, `timeSetEvent`), advapi32 (registry, if used), and DirectDraw/DirectSound/DirectInput surfaces | All references. recomp-kit lists the set; pcrecomp's `win32hle` implements it | H | The surface is large, but a single game needs only a slice. Track the used list from the import table |
| TS-8 | **Auto-stub for unimplemented imports** (correct stdcall/cdecl stack purge) with a loud log line | pcrecomp's `gen_unresolved_stubs`, recomp-kit's auto-stub generator, xboxrecomp's stub-first workflow. Without this, one missing import blocks boot | M | The purge size comes from the import name decoration (`_Name@N`) or the import table. Do not hand-type it (pcrecomp's `stdcall_argc.py` does it from SDK decorations) |
| TS-9 | **Unimplemented-instruction marker**: emit a visible trap or comment, count them, and have the build report them | xboxrecomp greps for `/* mnemonic */` comments to find gaps. recomp-kit has an "unlifted-address trap" at run time | L | Cheap and catches the most common silent failure. Put it in the build report |
| TS-10 | **Crash and trace reporting**: fault address, guest call stack (or last-N calls), register dump; a build option for a full call trace | thotd: `--calltrace` build option. pcrecomp: crash report. recomp-kit: run reporting | M | A full trace build is too slow to play with; keep it as a separate build flag |
| TS-11 | **Video output**: scaling 640x480 framebuffer to the host window; windowed mode; fullscreen toggle | thotd F11, pcrecomp present module, all hosts. A playthrough without these is unplayable | M | Milestone 1 needs windowed + fullscreen. Scaling modes (sharp, CRT, integer) are differentiators |
| TS-12 | **Audio output** for DirectSound-style buffers (mixing, play/stop, volume) | thotd's game has sound; playthrough needs it. recomp-kit has a QMixer; xboxrecomp has a software mixer | H | A real dependency: a silent playthrough is not a playthrough. Test with a real sound path, not `SDL_AUDIODRIVER=dummy` only |
| TS-13 | **Input**: keyboard, mouse (with grab and relative motion) and the game's expected input API (DirectInput for the light gun) | thotd: mouse aiming, left/right click, F9/F10/F11 hotkeys, Ctrl+G grab. Every host has this | M | The light gun is mouse-driven in this game. Grab and raw motion matter for playability |
| TS-14 | **Settings and config persistence** (XDG on Linux, APPDATA on Windows) with a documented reset | thotd: `settings.conf`, launcher.conf. Users expect saved choices | L | Reset path must be documented in the README |
| TS-15 | **User-supplied input, never committed**: accept a disc image (`.cue`/`.bin`), ISO, zip or extracted folder; check it by hash; never commit game bytes or lifted C | All references (pcrecomp's `audit_repo`, recomp-kit's config-only repo, thotd's `.gitignore` rules). PROJECT.md makes this a constraint | M | Disc image support (`.cue`/`.bin`) is itself a feature. Hash-checking the disc or the exe is a differentiator for reproducibility |
| TS-16 | **Game-specific binary patches before lifting** (for example the no-CD patch) declared in config | thotd `patch_nocd.py`, n64recomp TOML patches, recomp-kit `patches`. Needed for this game | L | Keep patches as data in the game's config, applied to a copy of the exe. Never edit the user's file |
| TS-17 | **Per-game config**: addresses, stub list, skip list, symbols, patches, input map, in one file | recomp-kit `game.toml`, n64recomp TOML, xboxrecomp `default_functions`, thotd per-game seeds | M | This is what makes a second game cheap. Keep it data-only |
| TS-18 | **Build driver** that produces a runnable Linux binary from the lifted C or LLVM IR, with an optimized and an unoptimized setting | All references. thotd: `PCRECOMP_GEN_OPT`; generated C at -O0 is "far too slow to play" | M | The pipeline's last stage. Optimized output has to be the default for playtesting |
| TS-19 | **Split output** into many translation units, so build time and rebuild time stay sane | xboxrecomp `--split 250`; n64recomp one file per function; thotd: 877k generated lines | M | A single huge file is the usual cause of multi-hour builds. Splitting also makes incremental rebuilds possible |
| TS-20 | **Deterministic output**: same input gives byte-identical output | recomp-kit cache keyed by input hash; the project's own goal to compare against thotd output (PROJECT.md active requirement). Without it, differential comparison is noise | M | A hard requirement for comparison, not only a nicety. Keep the generator free of timestamps, hash-map iteration order and unordered parallel output |
| TS-21 | **Reproducible build from a clean checkout** (submodules, toolchain version pinned, one command) | All references. thotd: `zig 0.17.1` pinned; recomp-kit: presets and pinned Python | L | Pin the LLVM and zig versions from day one |

---

## Differentiators

Features that set pe-recomp apart or that the first milestone benefits from. Marked **[M1]** where they are needed for the milestone itself.

| # | Feature | Value Proposition | Complexity | Notes |
|---|---|---|---|---|
| D-1 | **LLVM IR as the lift output** (textual `.ll`, optionally bitcode) **[M1]** | None of the six references does this for x86-32 PE: all emit C or C++. LLVM IR gives Linux, Windows and Android from one IR via LLVM backends (PROJECT.md key decision) | H | Trade-off: C is easy to read and debug (xboxrecomp states this as its reason for C). Textual IR keeps most of the readability. Keep the `.ll` text in the build tree so a human can diff a function |
| D-2 | **Per-function differential oracle** (Unicorn or the host CPU runs the original bytes and the lifted function over the same random and edge-case inputs, then compares registers, flags and memory) **[M1]** | pcrecomp's `difftest` and xboxrecomp's conformance suite do this. The project's own correctness check also needs it. Cheaper than full-game runs for finding lift bugs | H | Start with Unicorn (pcrecomp uses it). xboxrecomp's oracle is the real CPU under Wine, which is harder to run on Linux |
| D-3 | **Output comparison against thotd-recomp** (frame dumps, function-level diffs, screenshots at fixed virtual times) **[M1]** | PROJECT.md active requirement. thotd has `THOTD_DUMP` and one-frame capture to build on | M | Needs TS-20 (determinism) and D-4 (replay) first |
| D-4 | **Deterministic replay with a virtual clock** (scripted input, fixed frame time, no wall clock) **[M1]** | thotd's `THOTD_REPLAY` with a virtual clock is the reason a full playthrough can be checked on every change. The only way to make "does it still play" testable | M to H | Wrap time functions (`timeGetTime`, `GetTickCount`, `timeSetEvent`) at the import layer. Keep the scripts as data |
| D-5 | **Cache by input hash, idempotent stages** (lift, codegen, compile per file) | recomp-kit reruns only affected chunks on a config edit. A full lift of this game is "several minutes" in thotd and the release build is "tens of minutes" | M | Depends on TS-19 (split output) and TS-20 (determinism) |
| D-6 | **Native re-rendering** (record polygons from the game's software rasterizer and redraw at a higher resolution) | thotd's native 2x to 4x path: 3D sharp, about 60% faster than the game's own rasterizer. Needs an intercept layer for the draw calls | H | This is a thotd feature, not a pe-recomp milestone feature. Keep it as a later renderer backend that uses the same intercept seam |
| D-7 | **Host abstraction seam** (`os.h`-style): the only place that touches the OS, with Linux, Windows and Android implementations behind it | recomp-kit's `platform/os.h`; pcrecomp's `native32` vs `win32hle` split; PROJECT.md wants three platforms. Retrofitting this later is expensive | M | Recommend building it in milestone 1 even though only Linux is used. Cheap now, expensive later |
| D-8 | **Two runtime hosts for one lifted program**: a "forward to real Windows" host (native32-style) and an "implement it" host (win32hle-style) | pcrecomp ships both; thotd ships Linux and Windows hosts. Lets the Windows build run with no shims (fast path) while Linux gets full HLE | H | Only worth it if the Windows target arrives early. For milestone 1, implement the Linux host only, behind D-7 |
| D-9 | **Scaling and window modes** (sharp, smooth, CRT, nearest, integer, 2x to 4x native, F9 settings panel, F10 overlay with FPS and score) | thotd and pcrecomp both have them; players notice | M | Nice for playtesting; keep out of the milestone critical path, except for the overlay (it is the way to see FPS in tests) |
| D-10 | **Game-specific mods and hooks** (Lua 5.4 in recomp-kit; `recomp_lookup_manual` in xboxrecomp; single-file output for link-time override in n64recomp) | Lets users change game behaviour without touching generated code. recomp-kit, xboxrecomp and n64recomp all do some version of this | H | Anti-feature for milestone 1 (see below). Design the override seam now, so generated code never has to be edited |
| D-11 | **Lifter coverage report** (per build: count of unknown instructions, unresolved imports, unresolved indirect calls, function count) | recomp-kit `translation coverage and import reports`; xboxrecomp's gap-finding by grep. Turns "it crashed" into a short list | L | Cheap. Include in milestone 1 |
| D-12 | **Symbol recovery inputs** (linker MAP, PDB, Ghidra, IDA names) merged into one name source | pcrecomp's `merge_names`, xboxrecomp's Ghidra naming (optional). Improves crash reports and diffs | M | Optional. Names make diffs readable, not correct. thotd's game may ship a MAP file; check |
| D-13 | **Crash and trace options that match the reference** (call trace build, one-frame capture by signal or key) | thotd's `--calltrace` and `THOTD_CAPDIR`; reference-to-reference comparison | M | Useful for D-3. Keep behind a build flag |
| D-14 | **Shared launcher** (CUI in thotd, Dear ImGui in recomp-ui, web in recomp-kit, desktop app in Recomp Toolkit) | Users who are not developers need one. thotd proves the value | H | Anti-feature for milestone 1: a CLI that runs the full pipeline is enough. Add the launcher once the pipeline is stable |
| D-15 | **Packaging per platform** (APK with the game inside, `.app`, Windows folder, Linux AppImage or folder) | thotd: APK; recomp-kit: packaging per target incl. iOS | M to H per platform | Deferred. For Android, decide early whether the game goes in the APK or is copied on first run (thotd does the former, unpacking on first start) |
| D-16 | **Shader and texture pipeline** (D3D shader translation, texture upscaling, widescreen) | xboxrecomp has NV2A to HLSL translation; thotd's roadmap has widescreen and upscaled textures | H | This game uses DirectDraw and a software rasterizer, so no shader translation is needed here. Keep out of scope for this milestone |

---

## Anti-Features

Things to deliberately not build, with the reason each reference or PROJECT.md supplies.

| Anti-Feature | Why Avoid | What to Do Instead |
|---|---|---|
| **Runtime interpreter or JIT fallback for code the lifter missed** | PROJECT.md excludes emulation. wraitii's toolkit uses a baseline JIT for missing code; it is not AOT | Fail loudly at the call site (TS-9 trap, TS-8 stub log), and fix the lifter |
| **Shipping game bytes, lifted C or LLVM IR in the repo** | PROJECT.md constraint. All references follow it; pcrecomp's `audit_repo.py` checks it | Keep `game/`, `work/`, generated output and disc images in `.gitignore`. Run an audit script before any publish |
| **Hand-editing generated output** | Re-lifting overwrites it, and the next lift silently drops the fix. The project's own AGENTS notes say generated C is never committed | Put every change in the config (patches, stubs, hooks) or in the override layer (D-10) |
| **Ghidra or IDA as a hard dependency** | recomp-kit requires Ghidra for the first translation; xboxrecomp and pcrecomp keep it optional. A required GUI tool blocks users and CI | Make analysis tools optional inputs that improve names and coverage. The pipeline must run without them |
| **Python in the critical path** (the thotd lifter's current state) | thotd's roadmap is to remove it. This project chose Zig for the tool (PROJECT.md) | Build the lifter in Zig from the start. Do not port Python code line by line; port the behaviour, with the differential tests as the acceptance check |
| **Wine as a runtime** | thotd: "Wine does not work" (`0x00400000` is always taken under Wine). Users cannot rely on it | Run the Windows build natively. On Linux, use the Linux host |
| **Full DirectX 8/9 shader or Direct3D 10+ translation in milestone 1** | recomp-kit and xboxrecomp spent most of their effort there. This game does not need it (DirectDraw, software rasterizer) | Out of scope until a second game needs it. Keep the graphics seam (D-7, D-8) so it can be added |
| **Multiplayer networking** | recomp-kit lists it as out of scope for its first version; this game is single-player | Out of scope |
| **Packing and DRM support (SafeDisc, SecuROM, Steam stub)** | pcrecomp needs a whole subsystem for it; the thotd disc is unpacked. recomp-kit also excludes packed or DRM-protected executables | Detect the packer and stop with a clear message (pcrecomp's `analyze_sections` does the detection). Do not try to unpack in milestone 1 |
| **64-bit PE in milestone 1** | PROJECT.md defers it. pcrecomp has a separate 64-bit path (`disasm64`, `lift64_cpu`) with a different stack and exception model | Keep the file layout ready (the disassembler and lifter should not hard-code 32-bit assumptions), but do not implement |
| **Per-function C patches embedded in the lifter output** (xboxrecomp-style hand edits in `recomp_*.c`) | Same problem as hand-editing: lost on re-lift | Use the override layer |
| **A GUI launcher before the CLI pipeline works end to end** | thotd spent visible effort on its launcher while the game itself was not yet played start to finish (README "Status") | Finish the CLI pipeline and the playthrough first (D-14 later) |
| **Claiming "playable" before a full run has been recorded** | thotd README says nobody has played it start to finish; PROJECT.md's known-gap note says the same | Use D-4 replay runs as the proof. Record the run, not a claim |

---

## Feature Dependencies

```
PE parser (TS-1)
    └──> Function discovery (TS-2)
             └──> x86 decoder/lifter (TS-3)
                      ├──> Watcom/SEH frames (TS-4)
                      ├──> Indirect dispatch (TS-5)
                      ├──> Unimplemented-instr trap (TS-9) ──> Coverage report (D-11)
                      └──> Output (LLVM IR, D-1)
                               ├──> Split output (TS-19) ──> Cache by hash (D-5)
                               └──> Deterministic output (TS-20) ──> Diff vs thotd (D-3)
                                        └──> Replay + virtual clock (D-4) ──> Diff vs thotd (D-3)

Guest memory model (TS-6)
    └──> Import shims (TS-7) ──> Auto-stub (TS-8)
             ├──> Timing wrap for replay (D-4)
             ├──> Audio (TS-12)
             ├──> Video (TS-11) ──> Scaling modes (D-9)
             └──> Input (TS-13) ──> Hotkeys and overlay (D-9)

Host seam (D-7) ──> Second host (D-8)  [needed for Windows and Android]

Per-game config (TS-17) ──> Binary patches (TS-16), Stub list, Symbols (D-12)
Config overrides (D-10) ──> Mods (deferred), Link-time patches

Oracle (D-2) ──> needs lifter (TS-3) and guest memory model (TS-6)
Launcher (D-14) ──> needs CLI pipeline (TS-18) and settings (TS-14)
```

Key conflicts:
- **LLVM IR output (D-1) vs the readable-C advantage.** Not a hard conflict, but the team loses the easy "open the C file" debugging. Mitigate with textual `.ll` plus the per-function oracle (D-2).
- **Global-register vs explicit CPU-struct state model.** pcrecomp ships both (`recomp32` vs `recomp32_cpu`); xboxrecomp uses thread-local globals. The choice decides whether threads and reentrancy work, and it is hard to change later. Decide it before TS-5 and TS-6 are built.
- **Per-function oracle (D-2) vs speed of the first lift.** The oracle runs slowly. Run it on a sample, not the full image, in CI.

---

## MVP Recommendation for milestone 1 (thotd full playthrough on Linux)

Prioritize (must have):
1. TS-1 PE parser including delay imports, TS-2 function discovery with a seed file
2. TS-3 x86-32 lifter (incl. x87), TS-4 Watcom/SEH frames, TS-5 indirect dispatch, TS-9 unimplemented-instruction trap
3. TS-6 guest memory model, TS-7 import shims for the used list, TS-8 auto-stub with loud logging
4. TS-11 windowed and fullscreen video, TS-12 audio, TS-13 keyboard and mouse
5. TS-15 user-supplied input, TS-16 no-CD binary patch, TS-17 per-game config, TS-18 build driver
6. TS-19 split output, TS-20 deterministic output, TS-10 crash and trace reporting
7. D-7 host seam (cheap now), D-11 coverage report, D-4 virtual-clock replay, D-3 comparison against thotd output, D-2 per-function oracle on a sample

Defer:
- **D-5 cache by input hash:** add once the lift is stable (a clean build is fine for milestone 1)
- **D-6 native re-rendering, D-9 scaling modes:** after the playthrough is recorded
- **D-8 second host, D-15 packaging, Windows and Android:** after the Linux playthrough passes
- **D-10 mods and hooks:** keep the override seam only
- **D-14 launcher, D-16 shaders and textures:** later milestones

---

## Sources

- Local: `/home/galib/recomp-builds/thotd-recomp/third_party/pcrecomp/README.md` (feature inventory, pipeline table, tool list). HIGH.
- Local: `/home/galib/recomp-builds/thotd-recomp/README.md`, `AGENTS.md` (host feature list and state, replay, dumps, call trace, Wine limits), `docs/roadmap.md` (Python removal, pcrecomp port plan). HIGH.
- Local: `/home/galib/recomp-builds/pe-recomp/.planning/PROJECT.md` (requirements, out-of-scope list). HIGH.
- https://github.com/N64Recomp/N64Recomp (README: pipeline, overlays, single-file patch mode, TOML config). HIGH for claims, MEDIUM for completeness.
- https://github.com/sp00nznet/xboxrecomp (README: pipeline, runtime libraries, conformance suite, "What To Expect" bring-up loop, projects table). HIGH for claims.
- rexglue-sdk (README and wiki summaries via web search; https://github.com/rexglue/rexglue-sdk). MEDIUM: summaries, not read in full. Xbox 360 PowerPC, so only the architecture is relevant.
- veritr1x/recomp-kit (README summaries via web search; DeepWiki architecture page for the Need for Speed fork). MEDIUM: not cloned.
- Not verified: specific version and status of the veritr1x/recomp-kit tests; the current rexglue API. Gap: no reference is an x86 PE to LLVM IR tool, so the LLVM IR decision (D-1) has no direct precedent to check against.

## Open questions for requirements

1. Is the LLVM IR output textual (`.ll`) only, or also bitcode? Affects diff tooling and build time (D-1).
2. Which register and state model: global registers, or an explicit CPU struct? (see Key conflicts)
3. Which Win32 import set does thotd need? Compute it from the import table (TS-7) before designing the shim layer.
4. Does thotd's game ship a MAP or PDB? (D-12)
5. Is Android in the game APK (thotd's choice) or copied on first run? (D-15)
