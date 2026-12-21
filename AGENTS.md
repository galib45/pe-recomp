<!-- GSD:project-start source:PROJECT.md -->

## Project

**pe-recomp**

A reusable static-recompilation toolkit. It lifts 32-bit x86 Windows (PE) programs to LLVM IR and builds them into native applications. Individual game projects (such as `thotd-recomp`) use it as a library-like toolkit, and supply their own distribution handling, game-specific patches and verification. It is written in Zig, with the host runtimes in C.

Target platforms: Linux first (milestone 1), then Windows and Android. 64-bit PE comes later.

**Core Value:** Lift a user-supplied 32-bit Windows executable to LLVM IR and build a working native Linux binary, with the lifter proven correct per function and each build's gaps reported. If the lifter is not correct, nothing built on it works.

### Constraints

- **Language**: Zig for the tool, C for host runtimes — chosen by the user
- **Input**: user-supplied, already-extracted game files; nothing copyrighted is committed — legal and distribution reasons
- **Scope**: 32-bit x86 Windows only for now — 64-bit deferred
- **Platforms**: Linux first; Windows and Android are later milestones — sequencing
- **Toolchain**: not pinned; the build reports the zig version it used, and the project follows zig upgrades in its own code

<!-- GSD:project-end -->

<!-- GSD:stack-start source:research/STACK.md -->

## Technology Stack

## Recommended Stack

### Core Technologies

| Technology | Version | Purpose | Why Recommended |
|------------|---------|---------|-----------------|
| **Zig** | **0.17.1** (stable, 2026-11-02) | The tool: PE loader, x86 lifter, IR emitter, build driver. Also the cross C compiler (`zig cc`) and build system (`build.zig`). | Same version as `thotd-recomp` today; not pinned, so the project follows zig upgrades in its own code. Zig cross-compiles to Linux, Windows and Android targets from one host with no per-platform toolchain setup. Confidence: HIGH (official download page, release notes). |
| **LLVM/Clang as bundled by Zig** | **22.1.8** (inside Zig 0.17.1; `zig cc` is Clang 22.1.8) | Codegen from lifted IR to object files, via `zig cc -c foo.ll`. | Using the compiler Zig ships avoids version drift. Zig 0.17.1 already accepts textual `.ll` input: I verified `zig cc -c -O2 add.ll` produces an x86-64 ELF object locally. Confidence: HIGH. |
| **Textual LLVM IR (`.ll`)** | LLVM 22 syntax (what `zig cc` accepts) | The lift output. Our Zig code writes `.ll` text, one file per module or function group. | Emitting text keeps the Zig tool free of any LLVM C API link dependency, so LLVM version churn does not break the tool. Zig's own roadmap (release notes, item 7) moves away from linking LLVM as a library toward a process dependency on Clang, so a text pipeline is the future-proof choice. Confidence: HIGH for the mechanism, verified by probe. |
| **Zydis** | **4.1.1** (tag `v4.1.1`, 2025-02-16; needs Zycore ≥ 1.5.0) | x86 instruction decoding (32-bit legacy mode) for the lifter. | Mature, MIT-licensed C library with an amalgamated build, so it drops into `build.zig` as C source. Its decoded-instruction struct gives operands, implicit registers and flag effects, which the lifter needs. Confidence: HIGH for version and C-source form; MEDIUM-HIGH for the feature match, from documentation rather than a test build here. |
| **C11 host runtime** | Built by `zig cc` (Clang 22.1.8) | Win32, DirectX-shaped and host-service shims (`kernel32`, `user32`, `ddraw`/`d3d` shims, file I/O, timers, input, sound). | Requested by the user. C matches the reference projects and the existing `thotd-recomp` host. The runtime is compiled with the same `zig cc` as the lifted code, so one toolchain builds everything. Confidence: HIGH. |
| **SDL 3** | **3.4.22** (tag `release-3.4.22`, 2026-12-01) | Window, input, audio and the frame blit on Linux, Windows and Android. | SDL3 is the current line (3.4.x releases through 2026); SDL2 is the older line (latest 2.32.10). Starting a new host now on SDL3 avoids a migration later. The game's 640x480 picture is a software framebuffer, so SDL's renderer is enough. Confidence: HIGH for the version; MEDIUM for the choice. The Android port of SDL3 must be re-verified (the existing project's SDL2 Android path is proven, SDL3's is not). |

### Supporting Libraries

| Library | Version | Purpose | When to Use |
|---------|---------|---------|-------------|
| **Capstone** | **5.0.9** (stable, 2026-05-28) | Independent disassembler, used only as a test oracle for the decoder. | Use in tests to cross-check Zydis output and catch decoder mistakes. Do not link it into the product. Do not use the 6.0.0-Alpha line (latest Alpha11, 2026-09-21), which is pre-release. Confidence: HIGH. |
| **Android NDK** | **r30** (latest on `android/ndk`); existing project uses 27.2.12479018 | Bionic sysroot and clang headers for `aarch64-linux-android` and `x86_64-linux-android`. | Use r30 for new Android builds if the Zig cross-compile works with it. Keep 27.2 as the fallback because the existing project has proven it. Confidence: MEDIUM (version verified; Zig 0.17.1 plus NDK r30 combination not tested here). |
| **Gradle + CMake (Android packaging only)** | Current AGP and CMake per the SDL3 Android template | Packages the `.so` and the game data into an APK. | Only for the Android milestone. The lifted code and host compile to a shared library with `zig cc`; Gradle wraps it. Confidence: MEDIUM. |
| **stb_image_write** (single-header, public domain or MIT) | Current `master` | Writes frame dumps as PNG for visual comparison with the `thotd-recomp` output. | When comparing frames against the existing project's output. Confidence: MEDIUM (tool choice is reasonable; not checked for version). |

### Development Tools

| Tool | Purpose | Notes |
|------|---------|-------|
| `zig build` (0.17.1) | Builds the tool, the Zydis C source, the host runtime and the lifted `.ll` files. | Use `b.addCSourceFiles` for Zydis and Zycore, `b.addObject` or `b.addSystemCommand("zig cc -c ...")` for lifted `.ll` modules. The 0.17 Build Server Protocol and `zig build -fincremental --watch` speed up iteration on x86_64-linux. |
| `zig cc -c -O2 foo.ll` | Compiles lifted IR to an object file. | The single codegen path. Use the same command on every target, changing only `-target`. |
| `llvm-as` / `opt -verify` (LLVM 22 only) | Syntax and verifier check on generated `.ll`, optional. | Prefer the LLVM 22 tools that match Zig. The system clang here is 23.1.5, so do not mix it into the pipeline without a test. |
| `zig cc` target triples | `x86_64-linux-gnu`, `x86_64-windows-gnu`, `aarch64-linux-android`, `x86_64-linux-android` | Lifted IR must not hard-code a target triple. The probe produced the warning `overriding the module target triple with x86_64-unknown-linux...`, so emit no `target triple` line and let `zig cc` set it. |
| `gdb` / `lldb` with `-g` debug info | Debugging lifted code. | Emit `!dbg` metadata from the lifter for guest source addresses. Keep this in mind from the start; retrofitting debug info is expensive. |

## Installation

# Toolchain (not pinned; currently the same version as thotd-recomp)

# Zig 0.17.1 from https://ziglang.org/download/ (verify the minisign signature)

# Decoder: vendor Zydis v4.1.1 and Zycore v1.5.0 (git submodule at a tag, or the amalgamated tarball)

# Test oracle only (not linked into the product): Capstone 5.0.9

# Use the tagged 5.0.9 source, not 6.0.0-Alpha*.

# Host: SDL 3.4.22 (vendor the tagged source; build with zig/build.zig)

# Linux system packages for SDL3 (verify the exact list against the SDL3 build docs)

# sudo apt install pkg-config libx11-dev libwayland-dev libasound2-dev libpulse-dev

# Android (later milestone): NDK r30 with the SDK's CMake and platform matching the SDL3 Android template

## Alternatives Considered

| Recommended | Alternative | When to Use Alternative |
|-------------|-------------|-------------------------|
| Zydis 4.1.1 (decode) + own Zig lifter (semantics) | Write our own x86 decoder in Zig | Only if Zydis's 32-bit mode or licensing becomes a problem, or if decode speed dominates. A full 32-bit decoder (incl. x87 and SSE) is a large, error-prone project, so this is not the default. |
| Zydis 4.1.1 | Capstone 5.0.9 | Capstone is reasonable for disassembly listings and as the test oracle. Its operand detail is aimed at analysis, not lifting, so keep it as the oracle. |
| Textual `.ll` written by Zig | LLVM C API via `@cImport` of `llvm-c` headers | Only if you need in-memory IR manipulation or LLVM passes running inside the tool. The C API ties the tool to one LLVM version and to header churn; the text path avoids that. |
| `zig cc -c foo.ll` (Zig's bundled clang) | System `clang` or `llc` | Use system tools only for debugging; keep the production pipeline on the Zig-bundled version. |
| SDL 3.4.22 | SDL 2.32.10 | Keep SDL2 only if the Android path must stay on the existing, proven build while SDL3 is verified. |
| SDL renderer blit of a software framebuffer | Translate Direct3D to OpenGL/Vulkan (WineD3D, DXVK) | Needed only if the game uses hardware Direct3D. The `thotd-recomp` project draws with its own software rasterizer, so this is not needed. |
| Own lifter using Zydis | remill (lifting-bits, v6.0.1, 2026-04-21) | remill is an active, C++ instruction-semantics library. Reasonable as a study reference or an optional backend. As a core dependency it adds a C++ build and an LLVM version pin, and it still leaves PE loading and x87 handling to us. |
| Watcom-aware calling-convention model in the IR | Generic C ABI | Watcom C defaults to register-based calling (`__watcall`, `-3r`) rather than stack-based C. Model the register convention in the IR so calls between lifted functions match the original. |

## What NOT to Use

| Avoid | Why | Use Instead |
|-------|-----|-------------|
| **mcsema** (lifting-bits) | The repository is archived (last push 2022-04-26; last release v3.0.26, 2021). It does not track current LLVM or current PE handling. | Our own Zig lifter on Zydis; study mcsema's design only. |
| **Capstone 6.0.0-Alpha*** in product code | Pre-release. The release notes show frequent instruction fixes (for example OOB fixes CVE-2026-55893/4 and changed enum names). | Capstone 5.0.9 for tests only, or Zydis for decoding. |
| **Linking the LLVM C API into the Zig tool** | Pins the tool to one LLVM major version and its headers. Zig itself is moving away from linking LLVM as a library. | Emit textual `.ll` and call `zig cc -c`. |
| **Running codegen with a system clang/LLVM that differs from Zig's** (for example system clang 23.1.5 against Zig's 22.1.8) | Two LLVM versions in one pipeline can accept or reject the same IR differently and make bugs hard to reproduce. | Use `zig cc` for every codegen step. |
| **SDL2 as the base for new host code** | The 2.32.x line is the older branch; new work should start on SDL3. | SDL 3.4.22 (see Alternatives for the exception). |
| **32-bit Windows host target** (`x86-windows`) | Tier 2 in Zig 0.17.1 and marked obsolescent (🪦). The lifted game is 32-bit guest code, but the host program can be 64-bit. | `x86_64-windows-gnu` (Tier 2, not obsolescent). |
| **Wine** as the Windows test environment | `thotd-recomp` reports that Wine uses the address the game needs (`cannot map ... at 00400000`). Wine is not a supported Windows environment. | Test on real Windows 10/11. |
| **A Python lifter as part of the new tool** | The user's constraint is Zig for the tool. `thotd-recomp` keeps Python only because of its history; its roadmap already aims to remove it. | Zig lifter. Keep `thotd-recomp` as the comparison baseline, not as a component. |
| **Copying code** from pcrecomp, the recomp-kit fork, xboxrecomp, n64recomp or rexglue | Out of scope per `PROJECT.md`: learning reference only. | Design from documentation and from our own tests. |

## Stack Patterns by Variant

- Target `x86_64-linux-gnu` with `zig cc -c -O2 foo.ll`; link the host with SDL3 built from the vendored source.
- Guest memory: the image is rebased at build time from its `.reloc` table (HIGHLOW fixups applied to the bytes), and the lifted code is emitted for the chosen base. Fixed mapping at `0x00400000` (`MAP_FIXED_NOREPLACE`) is an opt-in mode only.
- Because the host is 64-bit, guest pointers stay 32-bit values. Keep them as `i32` guest VAs in the IR. The lifted code uses the rebased addresses directly, so no runtime delta is added.
- Target `x86_64-windows-gnu`. The lifted code and the host runtime compile with the same `zig cc`.
- Map guest memory with `VirtualAlloc` at the rebased base chosen for the game (native Windows, not Wine). Replace the Linux host with the Windows host in `src/`; the IR is the same.
- Target `aarch64-linux-android` (arm64 phones) and `x86_64-linux-android` (emulator). Point `zig cc` at the NDK r30 sysroot.
- Package the `.so` with Gradle, using SDL3's Android project template.
- Keep the 27.2 NDK as the fallback (see Development Tools).
- Use LLVM's native `x86_fp80` type on x86 hosts. On `aarch64`, LLVM emits software library calls for `x86_fp80` operations. Correct but slower; measure before optimizing. Confidence: MEDIUM (LLVM behavior from general knowledge; not tested here).

## Version Compatibility

| Package A | Compatible With | Notes |
|-----------|-----------------|-------|
| Zig 0.17.1 | LLVM/Clang 22.1.8 (bundled) | Zig 0.17.1 is the version that ships with LLVM 22. Verified locally: `zig version` prints 0.17.1 and `zig cc -c add.ll` works. |
| Zig 0.18.0 (dev / next) | LLVM 23 (planned) | Zig 0.18 moves to LLVM 23. Re-run the lifter's `.ll` test suite on each Zig upgrade; textual IR changes between LLVM majors (intrinsic names, attributes). |
| Local system `clang` 23.1.5 / `llvm-as` 23.1.5 | Zig 0.17.1 (LLVM 22.1.8) | **Mismatch.** Do not use the system LLVM for production codegen. Keep it for optional syntax checks only. |
| Zydis 4.1.1 | Zycore ≥ 1.5.0 | Zydis's release notes name the minimum Zycore version. Vendor both at matching tags. |
| SDL 3.4.22 | SDL3 API only | SDL2 and SDL3 are different APIs. Do not mix headers. |
| Android NDK r30 | Zig 0.17.1 (`aarch64-linux-android`) | Not yet tested in this research. Confirm with a build. Fall back to 27.2 if it fails. |
| Capstone 5.0.9 | Test code only | Do not link into the product. |

## Sources

- https://ziglang.org/download/ — Zig latest stable 0.17.1 (2026-11-02); dev 0.18.0-dev. HIGH.
- https://ziglang.org/download/0.17.0/release-notes.html (via search) — Zig 0.17.0 bundles LLVM/Clang 22.1.8; LLVM 23 planned for Zig 0.18; Tier list (x86_64-windows Tier 2, x86-windows obsolescent); roadmap item to move from LLVM library to Clang process dependency. HIGH (official release notes, cross-checked with secondary summaries).
- https://api.github.com/repos/llvm/llvm-project/releases — LLVM latest stable `llvmorg-23.1.7` (2026-12-02); `llvmorg-22.1.8` (2026-06-16). HIGH.
- https://api.github.com/repos/libsdl-org/SDL/releases — SDL3 latest `release-3.4.22` (2026-12-01); SDL2 latest `release-2.32.10`. HIGH.
- https://api.github.com/repos/zyantific/zydis/releases — Zydis latest `v4.1.1` (2025-02-16); release notes give Zycore ≥ 1.5.0. HIGH.
- https://api.github.com/repos/capstone-engine/capstone/releases — Capstone stable `5.0.9` (2026-05-28); latest Alpha `6.0.0-Alpha11` (2026-09-21). HIGH.
- https://api.github.com/repos/lifting-bits/remill — remill `v6.0.1` (2026-04-21), repository pushed 2026-11-10, description "Library for lifting machine code to LLVM bitcode". HIGH for activity; MEDIUM on its fit.
- https://api.github.com/repos/lifting-bits/mcsema — archived; last release v3.0.26 (2021); last push 2022-04-26. HIGH.
- https://api.github.com/repos/android/ndk/releases/latest — NDK `r30`. HIGH for version; MEDIUM on Zig compatibility (untested).
- Local probe (this machine): `zig version` → 0.17.1; `zig cc -c -O2 add.ll` → ELF x86-64 object; warning about overriding module target triple; `clang --version` → 23.1.5. HIGH (direct test).
- `/home/galib/recomp-builds/thotd-recomp/README.md` — existing versions (Zig 0.17.1, NDK 27.2.12479018, SDL2 on Linux and Android, Wine not supported, `0x00400000` mapping issue). HIGH (project's own statement).

<!-- GSD:stack-end -->

<!-- GSD:conventions-start source:CONVENTIONS.md -->

## Conventions

Conventions not yet established. Will populate as patterns emerge during development.
<!-- GSD:conventions-end -->

<!-- GSD:architecture-start source:ARCHITECTURE.md -->

## Architecture

Architecture not yet mapped. Follow existing patterns found in the codebase.
<!-- GSD:architecture-end -->

<!-- GSD:skills-start source:skills/ -->

## Project Skills

No project skills found. Add skills to any of: `.claude/skills/`, `.agents/skills/`, `.cursor/skills/`, `.github/skills/`, or `.codex/skills/` with a `SKILL.md` index file.
<!-- GSD:skills-end -->

<!-- GSD:workflow-start source:GSD defaults -->

## GSD Workflow Enforcement

Before using Edit, Write, or other file-changing tools, start work through a GSD command so planning artifacts and execution context stay in sync.

Use these entry points:
- `/gsd-fast` for a trivial task inline, with no subagents and no PLAN.md
- `/gsd-quick` for small fixes, doc updates, and ad-hoc tasks
- `/gsd-debug` for investigation and bug fixing
- `/gsd-execute-phase` for planned phase work

Do not make direct repo edits outside a GSD workflow unless the user explicitly asks to bypass it.
<!-- GSD:workflow-end -->

<!-- GSD:profile-start -->

## Developer Profile

> Profile not yet configured. Run `/gsd-profile-user` to generate your developer profile.
> This section is managed by `generate-claude-profile` -- do not edit manually.
<!-- GSD:profile-end -->

## Git and branches

Trunk-based. `main` is the only long-lived branch and the GitHub default.

- **Work on `main`.** Commit each task atomically (`type(NN-MM): ...`), with the test suite green before each commit. Push `main` often. GSD runs with `git.branching_strategy: "none"`, so it does not create phase branches.
- **Mark phases with tags, not branches.** When a phase completes, tag its last commit `phase-N` (annotated: `git tag -a phase-N -m "Phase N: <name>"`) and push the tag. Existing tags: `phase-1` to `phase-4`.
- **Short-lived branches only for risky work** (an experiment that may be thrown away, or a change that will not keep the suite green for a while). Name them `exp/<topic>` or `fix/<topic>`, keep them to days, merge into `main` with a fast-forward or a PR, and delete them after the merge. Never stack one branch on another.
- **Never force-push `main`**, and never rewrite its pushed history.
- **Never commit game files or generated output.** `game/`, `*.exe`, `src/recomp/gen/`, lift output and scratch builds stay out of the repo. Before pushing, `git ls-files | grep -iE '\.exe$'` must print nothing.
- `.planning/state.json` is local GSD runtime state and is gitignored. The rest of `.planning/` is committed.

Why: the earlier per-phase branches (`gsd/phase-N-...`) were stacked on each other and never merged, so `main` fell behind and Phase 6 work landed on the Phase 4 branch. With one developer and a green suite as the gate, a single trunk plus phase tags keeps history linear and the published `main` current.
