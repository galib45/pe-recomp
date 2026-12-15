# Pitfalls Research

**Domain:** Static recompilation of 32-bit x86 Windows (PE) programs to LLVM IR, built as native apps for Linux, Windows and Android (Zig tool, C runtimes)
**Researched:** 2026-12-15
**Confidence:** MEDIUM overall. Items marked **[observed]** come from the local `thotd-recomp` notes and code (`AGENTS.md`, `docs/research/*.md`, `scripts/lifter/*.py`), so they were seen in practice. Items marked **[general]** come from x86, PE, LLVM and platform knowledge and were not re-verified against current sources in this pass.

**How to read this file:** each pitfall names the proposed phase that must prevent it. The roadmap does not exist yet, so the phase keys below are proposals. Roadmap creation should map them to real phases.

| Key | Proposed phase |
|---|---|
| P0 | Foundations: repo layout, legal boundary, determinism rules, test oracle plan |
| P1 | Input ingest: `.cue`/`.bin`, ISO 9660, zip, extracted folder into one virtual file system |
| P2 | PE loader and code discovery: sections, imports, relocations, tables in code, function finding |
| P3 | Lifter to LLVM IR: instruction semantics, flags, FPU, calling conventions, SEH metadata |
| P4 | Linux runtime: Win32 shims, DirectDraw, audio, timing, input, guest memory map |
| P5 | Verification: deterministic replay, comparison against `thotd-recomp`, full playthrough |
| P6 | Windows target |
| P7 | Android target |
| P8 | 64-bit guests (deferred) |

---

## Critical Pitfalls

### Pitfall 1: Indirect control flow that the lifter silently gets wrong

**What goes wrong:** Function pointers, jump tables (`jmp [table + reg*4]`), computed calls and callbacks reach code that a recursive-descent walk never sees. The result is either a crash at a random address or a call that falls into the wrong code. In a game, this usually looks like a menu that works until one specific screen is opened.

**Why it happens:** A static disassembler only follows direct `call`/`jmp` targets. Function addresses are stored as data (vtables, dispatch tables, callback registrations), and their targets can only be known from indirect sites. Indirect jumps need bounds recovered from the surrounding compare-and-branch code, and that analysis is often incomplete.

**How to avoid:**
- Use the PE relocation table as a source of code seeds. Any `IMAGE_REL_BASED_HIGHLOW` entry that points into `.text` is a candidate code pointer. The local project does this in `scripts/lifter/scan_missing.py` **[observed]**. Its scan requires the relocation table to exist, because without it a code pointer cannot be told apart from an ordinary number.
- Recover jump tables by pattern: a bounded index (`cmp`/`ja` before `jmp [table+reg*4]`), then read entries until the bound. Record each table as an explicit artifact with its entry count. Do not infer it silently.
- When a target is unknown at lift time, emit a call to a **diagnostic trap** that prints the guest address and stops. Never emit LLVM `unreachable` (it is undefined behaviour, and the optimiser may delete or reorder code around it). Never emit `nop`. The local project hit exactly this case: an `ICALL: unresolved VA` error that appeared only at run time **[observed]**.
- Keep the seed list as a generated, reviewable file with a provenance field (why each address was added). Hand-edits should be rare and noted.

**Warning signs:**
- Runtime messages such as `unresolved VA` or `ICALL` appear only after a screen is opened.
- The number of functions changes between lifts when nothing in the input changed.
- A new lift needs seed edits to run the same features.

**Phase to address:** P2 (discovery), with diagnostics in P3.

---

### Pitfall 2: Data inside the code section read as instructions

**What goes wrong:** Compilers, especially Watcom C of the late 1990s, place jump tables, string pools and constant tables in `.text`. A disassembler that sweeps linearly decodes them as instructions. Decoding then desynchronises and produces bogus functions, and the bytes of the real function that follows get lost.

**Why it happens:** An x86 decoder accepts almost any byte sequence. Nothing in the bytes says "this is data". Linear sweep and recursive descent both fail when data sits between functions or inside a function's flow.

**How to avoid:**
- Find data ranges from relocations, not by guessing. The local project treats a run of at least 32 relocations at a constant stride as a table, and excludes it from lifting **[observed]** (`scripts/lifter/exe_tools.py`, `MIN_RUN = 32`). A relocation that sits on an instruction's immediate or displacement field is a different case, so the check should separate the two.
- Treat import thunks (`FF 25 xx xx xx xx`, i.e. `jmp [IAT slot]`) as their own kind of entry, not as code to lift **[observed]**.
- Seed discovery from the entry point, exports, relocations and the import table. Add linear sweep only as a candidate source, with each result tagged as "linear, unverified".
- Compare the lifted function boundaries with the PE's own function info when it exists (for example `.pdata` on 64-bit; on 32-bit Watcom binaries you usually must infer them).

**Warning signs:** `(bad)` or invalid opcodes inside a function. Functions that run into the next function's padding. Functions whose "end" is in the middle of a table.

**Phase to address:** P2.

---

### Pitfall 3: Self-modifying code and patched binaries

**What goes wrong:** Two cases. (a) The game writes into its own code at run time, so the lifted code is no longer what runs. (b) The input is patched before lifting, for example to remove a CD check, so the lifted bytes differ from the user's file. If the patch is not described exactly, the output cannot be reproduced or checked.

**Why it happens:** 1990s game code sometimes patches itself (decryption stubs, runtime relocation, overlay loading, hooks). A pre-lift patch looks like a small convenience, so its verification is skipped.

**How to avoid:**
- Decide the policy in P0: **self-modifying code is unsupported unless a specific case is listed and tested.** Write it down as a supported/unsupported list.
- Detect writes into code ranges. Options: a static scan for stores that target `.text` addresses; in debug builds, a guard that makes code pages read-only and reports any write. The guard must not be left on in release builds.
- For a pre-lift patch, store the **exact diff** (offset, old bytes, new bytes) as data, apply it from the user's original input, and verify every byte outside the diff against the original. The local project knows only two bytes that differ between the disc `.exe` and `work/thotd_nocd.exe` **[observed]**. The pe-recomp tool should check that the full diff is that small, and fail otherwise.
- Keep the original input's hash and the patched output's hash in the build record.

**Warning signs:** The patched file differs from the original in more bytes than the known diff. The game works in one build and not after a re-lift. A crash happens only after a specific load, not at start.

**Phase to address:** P0 (policy), P2 (detection and patch handling).

---

### Pitfall 4: Integer and flag semantics that turn into LLVM undefined behaviour

**What goes wrong:** Guest arithmetic is wrapping and defined. LLVM IR is not, unless flags say otherwise. Typical errors:
- `add nsw`/`mul nuw` or `sdiv` on values that wrap in the guest. The optimiser then assumes they never wrap and removes checks.
- Shifts by a count equal to or larger than the width. On x86 the count is masked to 5 bits (for 32-bit operands), and a count of zero leaves the flags unchanged. In LLVM, an out-of-range shift yields poison.
- `idiv`/`div` with a divisor of zero, or `INT_MIN / -1`. x86 raises `#DE` (a guest exception). LLVM treats both as undefined.
- `inc`/`dec` do not update CF. `bsf`/`bsr` with a zero source leave the destination undefined. `imul` leaves some flags undefined. Lazy flag evaluation, if dead-flag elimination is wrong, changes branches.

**Why it happens:** It is easy to map `add` to `add` and assume the semantics match. The mismatch only shows up under optimisation, or in one rare input.

**How to avoid:**
- Never emit `nsw`, `nuw`, `nnan`, `ninf` or `exact` for guest arithmetic. Enforce this with a grep-based check in the test suite.
- Mask shift counts explicitly with `& 31` (or `& 63`), and generate the flag-preserving path for a zero count.
- Route divisions through a helper that checks for zero and `INT_MIN/-1` and raises a guest exception (see Pitfall 7).
- Build a per-instruction test corpus: run each instruction with edge-case operands on real x86 hardware (or a known-good emulator used only as an oracle), record the output registers and flags, and compare the lifted IR's result. This is the cheapest way to catch flag bugs.
- Keep flag emission lazy only if the dead-flag analysis is itself tested.

**Warning signs:** A result that differs between `-O0` and `-O2` builds. A branch that is wrong only for some values. Crashes that appear only on Android/arm64 (different shift and divide behaviour in optimised code).

**Phase to address:** P3, with the test corpus in P5.

---

### Pitfall 5: Strict aliasing and optimiser assumptions about guest memory

**What goes wrong:** The guest's memory is one big byte array. Lifted code reads it as `int`, `float`, `double` and `short` through casts, and it reads unaligned addresses (x86 allows that). Under LLVM's type-based alias analysis, the optimiser can reorder or drop loads and stores that actually alias. An unaligned `double` load can also be a fault under a sanitizer.

**Why it happens:** Guest memory is typed in the lifted code only by convention. LLVM treats typed accesses as non-aliasing unless told otherwise. Calls into the host runtime can also write memory the optimiser assumed was private.

**How to avoid:**
- In the IR, access guest memory through an `i8` base with `load`/`store` of the right integer or float type at `align 1`. Do not give LLVM `noalias` on the guest base pointer. Do not emit TBAA metadata for guest accesses.
- Treat the guest memory region as escaped at every call into the host runtime. The optimiser must assume a call can read or write any guest byte.
- Compile the host C side and the generated code with `-fno-strict-aliasing` during bring-up. Remove it only after the replay passes at the optimised level.
- The local project saw the same class of problem: misaligned `double` loads flagged by UBSan **[observed]**, and an optimiser that kept a value in a register across inline assembly **[observed]**.

**Warning signs:** `-O0` works and `-O2` does not. A game state that depends on the order of two memory operations. A sanitizer report about misaligned access.

**Phase to address:** P3 (IR emission rules), P4 (host ABI), verified in P5.

---

### Pitfall 6: Floating-point semantics: x87 extended precision, rounding and conversions

**What goes wrong:** Watcom-compiled code of this era uses the x87 FPU. Its registers hold 80-bit extended values, its control word sets precision and rounding, and its comparisons set status bits (C0, C2, C3). A lifter that maps x87 operations to host `double` gets different results in the last bit or in rare branch outcomes. In a shooter, a last-bit change can move a hit test or a physics step.

**Why it happens:** Host `double` is 64-bit. Intermediate results rounded to 64 bits differ from results kept at 80 bits. The mismatch is quiet, and it only matters where the game depends on exact values or exact comparisons.

**How to avoid:**
- Decide the policy in P0 and write it down: (a) 64-bit doubles everywhere, accepting drift, or (b) 80-bit `long double` with the host's x87 where available, or (c) software 80-bit emulation. The local project uses a software x87 stack with C `double` **[observed]**. That choice is a policy, not a fact to be assumed.
- Model the guest's control word: precision (Win32 normally runs with 53-bit precision, but check the guest's own `fldcw` calls), rounding mode, and the mask bits. Float-to-integer conversions in Watcom code usually switch to truncation with `fldcw`. Honour that.
- Handle unordered comparisons (NaN) with the right status bits. `fcom` sets C0, C2 and C3 for unordered results.
- Use `-ffp-contract=off` for generated code. Clang's default can fuse `a*b+c` into an FMA where the target has one, and AArch64 always does. Android arm64 builds are exposed to this, and x86 builds are not.
- Match out-of-range float-to-int results. x86 `cvttsd2si`/`fistp` return the "integer indefinite" value `0x80000000`. ARM saturates. Do not let the host's native conversion decide the result.
- Do not rely on host `sin`/`cos`/`fprem` for x87 `fsin`/`fcos`/`fprem`. Results and edge cases differ.
- The local project checked two FPU-dependent routines (an FDIV-check and an FPU-type probe) and found they were fine only after its own fixes **[observed]**. Make such checks part of the test list.

**Warning signs:** Results differ between x86 and arm64 builds. A menu or hit test is right on one machine and wrong on another. Values differ from the reference build in the last digit.

**Phase to address:** P3 (semantics), P5 (comparison against the reference), P7 (arm64 contraction).

---

### Pitfall 7: SEH, hardware exceptions and the guest's TEB

**What goes wrong:** Win32 code uses structured exception handling. The exception chain lives at `fs:[0]`, and the thread information block (TEB) is reached through `fs:[0x18]`. The game can raise exceptions itself (`RaiseException`), and the hardware can raise them (null dereference, divide by zero, stack guard page growth). A lifter that ignores these loses the handler, and a host that uses its own `%fs` for TLS breaks `fs:`-relative guest accesses.

**Why it happens:** Lifting to plain C or IR treats each function as a normal call. Handler frames are written and read through memory, so they are easy to miss. On 64-bit Linux, the host already uses `%fs` for thread-local storage, so a naive map of guest `fs:` onto host `%fs` corrupts both.

**How to avoid:**
- Make the guest TEB a region of guest memory, with `fs:`-relative accesses lowered to loads from it. Never map guest `fs` to the host's `%fs`.
- List which exception frames the target uses (scan for `mov fs:[0], reg` and `__try`-style prologues). Support those that are used. For the rest, fail loudly on first use.
- Map `STATUS_GUARD_PAGE_VIOLATION` into a defined path. The local project's Windows release build crashed inside `CreateWindowExA` because the TEB's stack bounds were corrupted by an optimiser-moved register **[observed]**. The lesson is that the stack bounds in the TEB must stay valid for the whole life of the thread.
- Decide the guest stack size and its growth policy in P4. The local project used a 256 KB main-thread stack on Windows and a 16 MB game thread **[observed]**. Write both numbers and the reason down.

**Warning signs:** Exit codes such as `0x80000001` (guard page) or `0xC0000005` (access violation). A crash only in the first call that re-enters the game from a Windows callback. A crash that happens only in the optimised build.

**Phase to address:** P3 (lowering), P4 (runtime and stack), P6 (Windows native behaviour).

---

### Pitfall 8: Calling conventions and callbacks from the host

**What goes wrong:** Three conventions are mixed up: Watcom's register-based default for its own functions, `stdcall` for Win32 imports and callbacks, and `thiscall`-like conventions for C++ methods. Callbacks from the host (a window procedure, an `EnumDisplayModes` callback, a timer function) enter guest code with the wrong argument locations or with callee-saved registers clobbered.

**Why it happens:** The convention is an attribute of each function, not of the file. The lifter has to recover it per function and per call site. Callbacks cross the boundary in the other direction and are easy to test only in the final program.

**How to avoid:**
- Record a calling convention for every discovered function and every indirect call site. Verify it against the binary (for example, which registers are read before they are written) and against the callers. Do not assume the Watcom default for every function.
- For each host-to-guest callback, write a test that calls it with the real argument layout and checks that `ebx`, `esi`, `edi` and `ebp` are preserved.
- Keep the callback stubs in one place, so a convention change touches one file.

**Warning signs:** A callback works with some arguments and gives garbage with others. A callee-saved register holds a different value after the callback returns. A mismatch appears only after a specific Windows message.

**Phase to address:** P3 (metadata), P4 (callbacks).

---

### Pitfall 9: Imports, thunks and "silent stubs"

**What goes wrong:** An import that the runtime does not provide is replaced by a stub that returns zero. The program keeps running with the wrong result, and the failure appears much later and far from the cause. The same happens when the game writes to its import address table (IAT) at run time, or looks up an import with `GetProcAddress` by string.

**Why it happens:** A stub that returns 0 makes the first build look like it runs. It hides which imports are missing, and it makes a shim-coverage report impossible.

**How to avoid:**
- Bind imports at load time and list every unresolved name. The local project's log check is "172 imports bound, 0 unresolved" **[observed]**. Make that a build-time gate, not a log line someone must read.
- A missing import returns an explicit error or calls a diagnostic that names the import on its first call. Never return 0 silently.
- Support imports by ordinal and by name. Check the export table of each shim DLL the game names.
- Treat the IAT as writable data. Lower indirect calls through the IAT as loads from it, so a game that patches the table still works.
- Generate a coverage report on every build: each import, the number of calls it received, and whether it was implemented.

**Warning signs:** The number of "unresolved" imports is not zero but the build passes. A feature (sound, joystick, a menu) does nothing and logs nothing.

**Phase to address:** P2 (binding), P4 (shims), P5 (coverage report).

---

### Pitfall 10: Guest address space on 64-bit hosts

**What goes wrong:** The guest uses 32-bit addresses, and the lifted code relies on absolute addresses (the image is at `0x00400000`). On a 64-bit host, storing a host pointer in a 32-bit guest variable truncates it. Guest memory can collide with host mappings (the local project found Wine commits `0x00332000`–`0x00430000` in every new process, so the game image cannot sit at its own base there **[observed]**). `MAP_32BIT` is x86-64 Linux only, so it is not available on arm64 Android.

**Why it happens:** The conversion between guest and host pointers is written in many places, usually with `(uint32_t)(uintptr_t)p`. Each one is a bug waiting for a host with a different layout.

**How to avoid:**
- Pick one guest-to-host translation (base plus offset) and use it everywhere. Do not cast host pointers to 32-bit integers in shims.
- Map the guest region at a fixed address with `MAP_FIXED_NOREPLACE` (Linux 4.17+) and fail loudly if it cannot be placed. Do not use `MAP_FIXED`, which silently replaces host mappings.
- Keep the image base a build-time parameter that the lifter writes into the IR, so a base change is a re-lift, not a hand edit.
- If the image cannot be placed at its base, relocate it by applying the relocation table. This is a re-lift requirement, because the absolute addresses in the lifted code have to change too.

**Warning signs:** The game works on one host and crashes at start on another, with an address near `0x00400000`. Pointer values differ between runs.

**Phase to address:** P4 (memory map), P6 (Windows and Wine), P7 (Android).

---

### Pitfall 11: Fixed-width types and host ABI differences

**What goes wrong:** Host C code uses `long`, `wchar_t`, `size_t` and `int` with sizes that depend on the host. On Windows `long` is 4 bytes and `wchar_t` is 2. On 64-bit Linux `long` is 8 and `wchar_t` is 4. Struct layouts and sizes then differ between the guest's view and the host's. Also, `char` is signed on x86 but unsigned on ARM Linux and Android.

**Why it happens:** Host structures are written by reading the Windows headers and then compiled for a different host without a check.

**How to avoid:**
- Use only fixed-width types (`int32_t`, `uint16_t`, ...) at the guest boundary, with a `static_assert` for each struct size and offset that the guest reads.
- Compile the host with `-fsigned-char` on every platform, so `char` behaves the same on arm64.
- Do not let the IR use host types. Every type in the IR is `i8`/`i16`/`i32`/`i64`/`float`/`double` with explicit sizes.

**Warning signs:** A struct field read back as garbage only on one platform. A string compare that works on x86 and fails on arm64.

**Phase to address:** P3 (IR types), P4 (host structures), P7 (arm64).

---

### Pitfall 12: Silent fallbacks hide lifter bugs

**What goes wrong:** Unknown instructions are lifted as `nop`. Unreachable code becomes `unreachable`. Unknown API calls return 0. Each of these lets a build pass while the output is wrong, and the failure is found in a playthrough, or never.

**Why it happens:** Fallbacks are the quickest way to get the first screen running. Each one is harmless alone and dangerous in combination.

**How to avoid:**
- Count every fallback. The build prints a summary, and any new fallback fails a check that compares it with a committed list.
- Use a single diagnostic path for all "not supported" cases, with the guest address and the instruction or import name.

**Warning signs:** The fallback count grows with each change. An earlier fallback is hit only at a later stage.

**Phase to address:** P3 and P5 (the gate), P0 (the policy).

---

## Moderate Pitfalls

### Pitfall 13: Timing, busy loops and the virtual clock

**What goes wrong:** Game code reads `GetTickCount`, `timeGetTime`, `QueryPerformanceCounter`, `rdtsc`, or a scanline counter, and loops until a time has passed. If the host returns a constant, the loop never ends. If the host returns real time, runs are not repeatable. Game logic often advances once per frame, so a faster display speeds the game up. Random seeds taken from `time()` also change each run.

**Why it happens:** Real time is the most direct implementation. Old games were tuned for one machine's frame rate, and they assume the timer and the display are stable.

**How to avoid:**
- Route every time source through the runtime, with one virtual clock. The local project advances a virtual clock by 1000/60 ms per shown frame in its replay mode **[observed]**. Use the same clock for normal play, so the replay and the play path do not diverge.
- Virtualise `time()` as well, and seed `rand` from the virtual clock or from a recorded seed.
- Check each `GetScanLine`-style loop. It must advance with the frame.
- Decide whether to cap the frame rate and say so. Tying logic to frames is the game's own design, so a 144 Hz display needs a frame cap to keep the speed right.
- Timers created with `timeSetEvent` run on real time in the local Windows build **[observed]**. Decide whether that is acceptable, and write it down.

**Warning signs:** A loop that never exits with a host that returns a fixed time. The game runs at double speed on a fast monitor. Two replays of the same input give different results.

**Phase to address:** P4 (clock), P5 (replay determinism).

---

### Pitfall 14: DirectDraw presentation and vsync

**What goes wrong:** The game writes into a surface it locked. Assumptions about its row stride (`lPitch`) being equal to the width break as soon as the surface has padding. A surface can be lost (alt-tab, mode change) and must be restored. `WaitForVerticalBlank` and flip semantics then disagree with the host's display. If native rendering skips the game's own writers, anything that reads the game's own surface back gets stale or black data **[observed]**.

**Why it happens:** DirectDraw is a memory-mapped API. Its behaviour is defined by the surface's pitch, lock state and flags, not by a simple framebuffer.

**How to avoid:**
- Honour `lPitch` on every lock. Test with a pitch larger than the width.
- Implement the surface-lost path (`DDERR_SURFACELOST`) and the restore call, and test it with a forced mode change.
- Decide where the 8-bit palette is converted to RGB, and how often. Palette changes mid-frame must be visible on the next present.
- Write down, for each shim, whether the game reads the surface after writing it. If the answer is yes, keep a copy that matches the original write path.
- Present on the host's vsync, but advance the game's clock by frames, not by host present time (see Pitfall 13).

**Warning signs:** A diagonal shear or a repeating pattern in the picture. A black screen after alt-tab. Flicker that changes with window size.

**Phase to address:** P4 (presentation), P5 (frame comparison).

---

### Pitfall 15: Scope creep in the DirectX shim

**What goes wrong:** The team writes a general Direct3D or DirectDraw translator. It takes months, and most of it is never used by the target game.

**Why it happens:** Each missing call looks like a small gap, and "complete" feels safer than "enough for this game".

**How to avoid:**
- Implement only the interfaces and methods the target game calls. Count calls per method on each run, and keep the list in the repository.
- Each shim method must state which games use it. A method used by no target is removed.
- Put the per-game list in P0 as a scope rule.

**Warning signs:** The shim directory grows faster than the list of target features. Methods exist with no caller.

**Phase to address:** P4.

---

### Pitfall 16: Audio device contention and CD audio

**What goes wrong:** DirectSound effects and CD music (from the `.bin` audio tracks) each open an audio device. On Android, SDL allows only one open device, and the second open fails. The local project found the CD music was silent on Android for this reason **[observed]**.

**Why it happens:** The two audio paths are written separately and each assumes it owns the device. CD audio in a disc image is raw PCM: 16-bit signed little-endian stereo at 44.1 kHz, one track per file region.

**How to avoid:**
- Have one audio device and one mixer. DirectSound buffers and the CD track are both inputs to that mixer.
- Check the open result of every device, and log a failure as an error.
- Test music and effects together, not one at a time.

**Warning signs:** `Audio device already open` in the log. Music plays in the desktop build and not on the phone.

**Phase to address:** P4 (audio), P7 (Android).

---

### Pitfall 17: Input semantics

**What goes wrong:** Games poll `GetAsyncKeyState` or the keyboard state, or read DirectInput's buffered data. A press and release within one frame can be lost, or a key can appear held after focus changes. Mouse input is relative (DirectInput movement) but the game may treat it as an absolute position. The local project found that the game's cursor is the sum of relative movement, so an absolute jump does not move it to a point **[observed]**.

**Why it happens:** Each input API has its own state model. Shims that map one to another without modelling both will be right in most frames and wrong in some.

**How to avoid:**
- For each input API the game calls, write down its state model (state polling, buffered, relative, absolute) and implement that model, not a generic one.
- Test press-and-release within one frame.
- On focus loss, clear the key state the game sees.

**Warning signs:** A key works only when held. The cursor drifts or jumps. A menu item is selected by the wrong amount.

**Phase to address:** P4.

---

### Pitfall 18: Lifting the output of a wrong input file

**What goes wrong:** The tool finds the wrong executable in a disc image or a folder (for example, a setup program, a different language version, or a second copy in a zip). The lift succeeds and the game runs with the wrong data.

**Why it happens:** Discovery by file name is easy and not unique.

**How to avoid:**
- Identify the input by a hash of the main executable, against a list of known good hashes per title, and by the PE's entry point and size. Reject unknown inputs unless the user confirms them explicitly.
- Print the identified title and version at the start of each build.

**Warning signs:** Missing or different data after a lift that succeeded. A build that works for one user and not another.

**Phase to address:** P1 (ingest), P0 (the rule).

---

## Distribution Format Pitfalls

### Pitfall 19: Disc images, ISO and zip inputs

**What goes wrong:**
- **`.cue`/`.bin`:** a raw `.bin` has 2352-byte sectors. Mode 1 user data is at offset 16 (2048 bytes). Mode 2 Form 1 user data is at offset 24. A reader that assumes 2048-byte sectors reads the wrong data. Multi-track discs have audio tracks, and `INDEX 00` gives a pre-gap. The `FILE` name in a cue sheet can differ from the file's name in case or be a relative path.
- **ISO 9660:** file names are often 8.3 uppercase with `;1` version suffixes. Joliet names are a separate directory tree. Some discs have both, with different contents in each.
- **zip:** entries can use `../` or absolute paths (zip-slip). Compression can expand a small file to a very large one (zip bomb). Zip64 and encrypted entries exist. A zip can contain a nested folder with the game inside.
- **Extracted folder:** the game refers to files with a case that differs from the file on disk. Win32 is case-insensitive and Linux and Android are not.

**Why it happens:** Each format has defaults that a reader can get wrong without an error. The failure appears as a missing file later.

**How to avoid:**
- Write the virtual file system once, with case-insensitive lookup and backslash-to-slash conversion. Test it against the file names the game actually opens.
- For zip: reject entries whose resolved path leaves the root, cap the total decompressed size, and cap the per-entry size. Handle zip64 explicitly, or reject it with a message.
- For cue/bin: read sectors using the mode from the cue sheet, and check the sector sizes against the `.bin` file length.
- For ISO: read both the ISO 9660 and Joliet trees, and say which one was used.
- Keep test images outside the repository, and check the hash before use.

**Warning signs:** `file not found` for a file that exists with a different case. A `.bin` of the wrong length for its sector size. Extraction writing outside the target folder.

**Phase to address:** P1.

---

## Copyright and Redistribution

### Pitfall 20: Shipping game-derived material

**What goes wrong:** The repository, a CI artifact, a release, or an APK contains game data, lifted output, or a derived asset. This is a legal risk for the project and the users. It is also a rule the project has already set (`PROJECT.md`: nothing copyrighted is committed).

**Why it happens:** Packing game data into a build is the easiest way to make a demo work. The local project made the Android APK include the game's data by default (`scripts/build_android.sh`, later changed to a disc import) **[observed]**. The user's game data should not be shipped by pe-recomp at all.

**How to avoid:**
- Treat generated C or IR, lifted output and disc-derived assets as derivative works. They are never committed and never published. Add `.gitignore` rules for the work folders and an automated check on committed files and CI artifacts.
- Never pack game files into an APK, a release or a container image. The Android build asks the user for their own copy, at run time, through the file picker.
- Keep a hash manifest of the expected inputs (a checksum is not the data) so a build can verify a user's copy without holding it.
- Do not reuse code or data from the reference projects. `PROJECT.md` says learning only. The local notes record that one reference (ReWrithe) is not licensed for reuse. Before any port, check the licence and keep the notice (pcrecomp is MIT, so a port keeps its copyright notice).
- Keep the project's own licence file. The local project still has none **[observed]**. Pick one in P0.

**Warning signs:** A file over a few MB in the repository that matches game sizes. A release asset whose name matches a game file. An APK that is larger than the program alone.

**Phase to address:** P0 (rule and checks), every release (P5, P6, P7).

---

## Reproducibility and Verification

### Pitfall 21: Non-deterministic or interrupted lifts

**What goes wrong:** The lifter output changes between runs with the same input (hash-map ordering, timestamps, file-system order). A comparison with `thotd-recomp` output is then meaningless. An interrupted run leaves a half-written file, or overwrites a committed seed list. The local project had exactly this: an interrupted run rewrote generated files and `seeds.py` **[observed]** (`AGENTS.md`, rule 3).

**How to avoid:**
- Sort every map and set before output. Emit no timestamps or absolute host paths in generated files.
- Write to a temporary file and rename it atomically. Hold a lock file for the whole lift.
- Record the input hash, the tool version and the options in the output's header, and check them on the next run.
- Make the lift a two-step process: a lift into a scratch folder, then a promotion into the tree only on success.

**Warning signs:** `git diff` shows changes in generated files after a lift with no input change. A build fails after a `Ctrl-C`.

**Phase to address:** P2 and P3 (output rules), P5 (comparison).

---

### Pitfall 22: "It runs" is not "it works"

**What goes wrong:** A demo or attract mode runs for minutes, and the project declares success. The first milestone is a full playthrough. Stages, boss fights, save data and the end screen are where most lifter and shim bugs hide. The local project's own notes say the game is "not yet played start to finish" **[observed]**.

**How to avoid:**
- Define the acceptance test before P4: a scripted, deterministic replay that covers every stage and the end screen, with a recorded frame hash or screenshot comparison.
- Mark each feature as "run", "compiled" or "not run", and do not claim anything beyond what was run. The local `AGENTS.md` has this rule already **[observed]**; carry it over.
- Keep the replay seeds and the virtual clock (Pitfall 13) in the same test, so a failure is reproducible.

**Warning signs:** A status that says "works" with no replay behind it. A feature verified only on one platform.

**Phase to address:** P5, and P0 for the rule.

---

## Compiler and Toolchain Pitfalls

### Pitfall 23: Optimiser and sanitizer defaults

**What goes wrong:** Zig turns on UBSan for C in Debug and ReleaseSafe builds. The first misaligned load ends the process with exit code 3 **[observed]**. Clang's SLP vectoriser kept a value in `xmm0` across an inline-assembly call that clobbers it, which broke the Windows path **[observed]** (`docs/research/windows-zig-native32.md`).

**How to avoid:**
- Turn sanitizers off for the generated code by default in `build.zig`, and keep them on only for the host runtime's tests.
- Keep inline assembly out of the optimised path, or put every value that must survive a call into `volatile` locals or a separate `noinline` function.
- Test at both `-O0` and the release optimisation level, against the same replay.
- Pin the target CPU to a baseline (the local project uses Pentium 4 / SSE2 on Windows and generic x86-64 on Linux **[observed]**). Without that, a build runs on the build machine and fails on others.

**Warning signs:** A release-only crash. A debug build that exits with an unexpected code.

**Phase to address:** P3 (build), P6 (Windows).

---

## Android and Windows Target Pitfalls

### Pitfall 24: Android ABI, pages and the phone

**What goes wrong:** The first APK was x86_64 only, and a real arm64 phone refused to install it **[observed]**. Newer Android devices use 16 KB memory pages, so an alignment that assumes 4 KB fails. Unpacking the game data on first start takes time and storage: the local project's measured data was about 950 MB held twice (APK plus unpacked) **[observed]**. Emulator GPU drivers can crash the emulator, not the app **[observed]**.

**Why it happens:** Development happens on an emulator with a single ABI, and the storage cost is not measured on a phone.

**How to avoid:**
- Build for arm64-v8a and x86_64 from the start, and test on a physical arm64 phone before calling Android done.
- Align `PT_LOAD` segments to 16 KB, and check `mmap` alignment for the guest region.
- Do not use `MAP_32BIT` on Android (Pitfall 10).
- Do not pack game data into the APK (Pitfall 20). Import from the user's disc at run time, and measure the phone's unpack time and storage.
- Test arm64 for FMA contraction and float-to-int conversion (Pitfall 6) and for `char` signedness (Pitfall 11).

**Warning signs:** `INSTALL_FAILED_NO_MATCHING_ABI`. A crash on first start on a phone and not on an emulator. Storage warnings after install.

**Phase to address:** P7.

---

### Pitfall 25: Windows target and the image base

**What goes wrong:** On Windows, the game's image must sit at `0x00400000` because its lifted code uses absolute addresses. Some systems (Wine) have that range committed in every process, and the game cannot start there **[observed]**. The MSVC and zig builds differ in their stack and image layout (the local project's notes **[observed]** record an MSVC-only path that worked and a zig path that needed a fix).

**How to avoid:**
- Treat the Windows image base as a fixed, documented constraint, with a clear error when it cannot be placed.
- Test on a real Windows machine and on Wine as separate results. A Wine result is not a Windows result.
- Keep one compiler policy for the Windows host, and record which one (MSVC or zig) each result came from.

**Warning signs:** A start failure with an address near `0x00400000`. A result reported from one toolchain applied to the other.

**Phase to address:** P6.

---

## Technical Debt Patterns

| Shortcut | Immediate Benefit | Long-term Cost | When Acceptable |
|---|---|---|---|
| Map unknown instructions to `nop` | The first screen runs sooner | Wrong output that is hard to trace | Never. Use a diagnostic trap (Pitfall 12). |
| Return 0 from unimplemented imports | Startup succeeds | Silent wrong behaviour far from the cause | Never. Fail at first call with the name (Pitfall 9). |
| Hand-edit `seeds` or generated files | Quick fix for one address | The next lift loses the fix | Only with a provenance note, and a check that it still applies |
| Ship game data in the APK | Works with no setup | Copyright risk; large download | Never for this project (Pitfall 20) |
| Use host `double` for all FPU work | Simple and fast | Last-bit drift; rare wrong branch | Acceptable as a stated policy, with the drift tested (Pitfall 6) |
| Disable sanitizers in the whole build | Release-like behaviour in Debug | Hides real misalignment and overflow | Only for the generated code, not the host runtime |
| Test on the emulator only | Fast iteration | Misses ABI, timing and storage problems | Development only; phone tests before a release |
| Mix real time and virtual time | Timers "just work" | Replays and comparisons not repeatable | Never for the comparison path |

## Integration Gotchas

| Integration | Common Mistake | Correct Approach |
|---|---|---|
| Win32 imports | Returning 0 from every unknown import | Fail at first call, print name; coverage report each build |
| DirectDraw | Assuming `lPitch == width` | Use the pitch from every lock |
| DirectInput / `GetAsyncKeyState` | Modelling one input API as another | Implement the model each call expects |
| SDL audio | Opening a second device for CD music | One device, one mixer |
| SDL / host window | Driving game time from present calls | Drive game time from frames on the virtual clock |
| zip / ISO / cue readers | Trusting the stored paths and sector sizes | Validate paths, sizes and modes; cap expansion |
| Android file picker | Picking a folder root that the system refuses | Pick the files the tool needs (see `docs/research/android-port-plan.md`) |
| Wine | Treating a Wine result as a Windows result | Report them separately |

## Performance Traps

| Trap | Symptoms | Prevention | When It Breaks |
|---|---|---|---|
| Per-access guest-to-host translation with a table lookup | Frame time rises with the number of memory accesses | One base-plus-offset translation; keep it inline | When the lifted code runs more than a few million accesses per frame |
| Whole-program optimisation that takes hours | Developers stop rebuilding; slow iteration | Per-file lift and build; cache by input hash | Any full-game lift on a laptop |
| Software x87 emulation on every operation | Slow maths-heavy scenes | Keep the stack in registers; measure before choosing 80-bit | When profiling shows the FPU helpers on the top list |
| Locking the whole surface per write | Frame drops in the presenter | Lock per frame, not per write | Once the game draws more than one surface per frame |
| Frame-sized copies for read-back | Memory bandwidth at 60 fps | Copy only the surfaces the game reads back | Native rendering at higher scales |
| Unpacking game data on every start | Slow first run; storage churn | Stamp file; skip when stamp matches | Large data sets on phones (about 500 MB) |

## Security Mistakes

| Mistake | Risk | Prevention |
|---|---|---|
| Zip extraction without path checks | Files written outside the game folder (zip-slip) | Resolve each path and reject any that leave the root |
| No cap on decompressed size | Disk or memory exhaustion from a zip bomb | Cap total and per-entry size; stream output |
| cue sheet `FILE` taken as a path without checks | Reads an unexpected file on the user's disk | Resolve against the cue's folder only; reject absolute paths |
| Guest memory mapped with `MAP_FIXED` | Silently replaces host mappings | `MAP_FIXED_NOREPLACE`; fail on conflict |
| Shim exposes host file system to the guest | The game can read or write any file | Expose only the virtual file system of the user's game |
| Logging user paths or account names into committed output | Personal data in the repository | Scrub paths in logs and generated headers |

## UX Pitfalls

| Pitfall | User Impact | Better Approach |
|---|---|---|
| Console windows during the build on Windows | Confusing pop-ups; the build looks broken | Launch child processes with no console window (the local launcher does this **[observed]**) |
| A build that succeeds with missing data | Game starts with wrong data and no message | Hash check of the user's copy; clear error |
| Silent audio failure | The game looks finished but has no music | Report the device error in the UI |
| Long unpack with no progress | Users think the app hung | Progress bar, as in the local Android import **[observed]** |
| Input behaves differently after a focus change | Keys stuck or lost | Clear the key state on focus loss |

## "Looks Done But Isn't" Checklist

- [ ] **Lifter:** The build passes, but the fallback count was never checked. Verify the count against the committed list (Pitfall 12).
- [ ] **Discovery:** Attract mode works, but a menu reached only through a function pointer was never opened. Verify with the replay of every screen (Pitfalls 1, 22).
- [ ] **Tables in code:** Lifted code runs, but a table was decoded as instructions. Verify each recorded table's range against relocations (Pitfall 2).
- [ ] **Patch:** The patched exe runs, but the diff was never checked against the original. Verify the byte-level diff matches the declared patch (Pitfall 3).
- [ ] **Flags and arithmetic:** Tests pass at `-O0`, but not at release. Verify that no `nsw`/`nuw` flags exist and that the release replay matches (Pitfalls 4, 5).
- [ ] **FPU:** Values match on x86, but arm64 differs. Verify `-ffp-contract=off` and the conversion results on arm64 (Pitfall 6).
- [ ] **SEH:** A game with a rare exception path works, but the path was never exercised. Verify the exception paths the game uses (Pitfall 7).
- [ ] **Callbacks:** The window procedure works, but a callee-saved register was not checked. Verify each callback's preserved registers (Pitfall 8).
- [ ] **Imports:** The build reports "0 unresolved", but the shim coverage report was never produced. Verify with the per-import call counts (Pitfall 9).
- [ ] **Memory map:** Runs on the build machine, but not on a second host. Verify on Wine, on a Windows machine, and on an arm64 phone separately (Pitfalls 10, 25).
- [ ] **Timing:** Replay matches once, but the second run differs. Verify two identical runs give identical frame hashes (Pitfall 13).
- [ ] **Surfaces:** The picture looks right, but the surface-lost path was never tested. Force a mode change and verify (Pitfall 14).
- [ ] **Audio:** Effects play, but the CD track is silent on one platform. Verify music and effects together on each platform (Pitfall 16).
- [ ] **Distribution:** A `.cue` works, but a zip with `../` entries was never tested. Verify the input readers against the malformed cases (Pitfall 19).
- [ ] **Copyright:** The repository builds, but a generated file or an APK includes game data. Verify with a check over committed files and build artifacts (Pitfall 20).
- [ ] **Reproducibility:** The lift succeeds, but a second lift produces a different file. Verify byte-identical output for the same input (Pitfall 21).

## Recovery Strategies

| Pitfall | Recovery Cost | Recovery Steps |
|---|---|---|
| Indirect target missed (1) | LOW | Add the address to the seed list with a provenance note; re-lift that function only |
| Table decoded as code (2) | MEDIUM | Add the range to the data list; re-lift; diff function boundaries against the previous lift |
| Patch diff wrong (3) | LOW | Restore the original input; re-apply the declared diff; re-hash |
| Flag or shift UB (4) | MEDIUM | Remove the offending flags; add the instruction to the corpus; re-run the replay at both levels |
| Aliasing miscompile (5) | MEDIUM | Turn off TBAA and aliasing assumptions for the function; re-test at release |
| FPU drift (6) | HIGH | Change the FPU policy; re-run the comparison; accept or fix each divergent result |
| SEH or TEB corruption (7) | HIGH | Find the optimiser step (bisect), move the value into `volatile`, re-test the callback path |
| Callback convention wrong (8) | LOW | Fix the convention metadata for the function; add the callback to the test list |
| Silent stub hid a missing import (9) | MEDIUM | Make the stub fail; run the replay; implement the import |
| Address collision (10) | MEDIUM | Change the base map; re-lift if the base changes |
| Shipped game data (20) | HIGH | Remove from the history (rewrite), rotate any published artifacts, notify users. Avoid this by prevention. |
| Non-deterministic lift (21) | LOW | Fix the sort order; add a byte-compare test |

## Pitfall-to-Phase Mapping

| Pitfall | Prevention Phase | Verification |
|---|---|---|
| 1. Indirect control flow | P2, P3 | Count of unresolved sites is zero or listed; replay of every screen |
| 2. Data in code | P2 | Each table's range matches relocation runs; no `(bad)` opcodes in functions |
| 3. Self-modifying code and patches | P0, P2 | Patch diff equals the declared diff; write-detection build shows no writes |
| 4. Flags and integer UB | P3, P5 | Per-instruction corpus passes; no `nsw`/`nuw` in output |
| 5. Aliasing | P3, P4 | Replay matches at `-O0` and release |
| 6. Floating point | P0, P3, P5, P7 | Comparison against reference; arm64 conversion tests |
| 7. SEH and TEB | P3, P4, P6 | Exception-path tests; TEB stack bounds check at thread start |
| 8. Calling conventions | P3, P4 | Callback test list with register checks |
| 9. Imports and stubs | P2, P4, P5 | Build gate on unresolved count; per-import coverage report |
| 10. Address space | P4, P6, P7 | Start test on each host; `MAP_FIXED_NOREPLACE` failure path |
| 11. Types and ABI | P3, P4, P7 | `static_assert` for each struct; arm64 build run |
| 12. Silent fallbacks | P0, P3, P5 | Fallback count compared with committed list |
| 13. Timing | P4, P5 | Two identical replays give identical frame hashes |
| 14. DirectDraw and vsync | P4, P5 | Surface-lost test; pitch test |
| 15. Shim scope | P4 | Per-method call counts; unused methods removed |
| 16. Audio | P4, P7 | Music and effects together on each platform |
| 17. Input | P4 | Press-and-release within one frame; focus-loss test |
| 18. Wrong input file | P1, P0 | Hash check; reject unknown inputs |
| 19. Distribution formats | P1 | Malformed-input tests (zip `../`, bad sector sizes, case mismatch) |
| 20. Copyright | P0, every release | Check over committed files and artifacts; no game data in APK |
| 21. Reproducibility | P2, P3, P5 | Byte-identical output for the same input; atomic writes |
| 22. "Runs" vs "works" | P0, P5 | Full replay with recorded hashes |
| 23. Optimiser and sanitizer | P3, P6 | Release-level replay; sanitizer off for generated code |
| 24. Android ABI and pages | P7 | arm64 physical-phone test; `PT_LOAD` alignment check |
| 25. Windows image base | P6 | Start test on Windows; Wine reported separately |

## Sources

- Local project notes (HIGH for what they state, since they record observed runs): `thotd-recomp/AGENTS.md`; `docs/building.md`; `docs/roadmap.md`; `docs/research/windows-zig-native32.md`; `docs/research/android-port-plan.md`; `docs/research/native-2x-review.md`; `scripts/lifter/exe_tools.py`, `scan_missing.py`, `seeds.py`, `run_lift.py`.
- Local project requirements: `pe-recomp/.planning/PROJECT.md` (out-of-scope and constraints).
- General x86 and PE knowledge [general, not re-verified in this pass]: x87 precision and rounding control; `#DE` on divide errors; shift-count masking; the `cvttsd2si` indefinite value; Watcom's register calling-convention default; TEB and `fs:` use on Win32; ISO 9660 and Joliet layouts; raw CD sector layouts (Mode 1 and Mode 2); CD-DA sample format.
- General LLVM knowledge [general]: `nsw`/`nuw`/`nnan` semantics; shift and division poison and undefined behaviour; TBAA and `noalias`; `-ffp-contract` defaults; `unreachable` as undefined behaviour.
- General platform knowledge [general]: `MAP_32BIT` (x86-64 only); `MAP_FIXED_NOREPLACE` (Linux 4.17+); signed `char` on x86 and unsigned `char` on ARM Linux and Android; 16 KB page sizes on newer Android devices.
- Not checked in this pass: current publications on static recompilation post-mortems, and the exact current behaviour of the newest LLVM and Zig releases. Verify these before the roadmap commits to an approach.

---
*Pitfalls research for: static recompilation of 32-bit x86 PE programs to LLVM IR (Zig tool, C runtimes)*
*Researched: 2026-12-15*
