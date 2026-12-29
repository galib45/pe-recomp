# pe-recomp

A static-recompilation toolkit. It lifts 32-bit x86 Windows (PE) programs to LLVM IR, so they can be built into native Linux applications.

pe-recomp is a toolkit, not a finished game port. A game project uses it as a library-like tool and supplies its own distribution handling, patches and verification. The first such project is `thotd-recomp`, a recompilation of *The House of the Dead*, which is used as the comparison baseline.

**Status:** early and experimental. The integer and x87 lifting is checked instruction by instruction against the native CPU. `setjmp`/`longjmp` and `fs:` access are supported. Calling conventions, SEH exception handling, Win32 shims and the runtime library are not started. The one whole-game build still depends on its game project's host code and, for a few functions, on C from that project's previous lifter.

## What works today

- **Inspect** a PE file: headers, sections, and the executable's folder contents.
- **Disassemble** instructions at an address.
- **Analyze** a program: find its functions, indirect call and jump sites, jump tables and data inside code, with a reason for every unresolved site.
- **Lift** functions to textual LLVM IR (`.ll`):
  - one function (`--function`), checked against the native CPU on test vectors;
  - a whole program (`--all`), split into units, with unsupported instructions turned into logged traps or fallback declarations.
- Integer, flag and control-flow instructions are lifted, including `fs:` access, flat segment-register moves, mid-function entry points and `setjmp`/`longjmp`.
- x87 loads, stores, conversions, constants and arithmetic and compares are lifted, each form checked against the native CPU at 53-bit precision; some rarer forms (`fsqrt`, `fyl2x`, `fcomi` and others) are still refused. The lifted code uses 64-bit doubles, so results can differ from real 80-bit x87 (see `.planning/phases/05-x87-floating-point-lifting/05-PRECISION-POLICY.md`).
- Instructions not yet supported are refused by name, or trapped at run time with a logged reason.
- **First whole game:** thotd-recomp builds on Linux using this lift, with 4010 of 4171 functions from pe-recomp. It reaches the title screen, which looks the same as the old build's. The build still copies 22 function bodies from the old lifter and has 146 trap stubs. Gameplay with this version has not been verified. See `.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/06-09-RUN-LOG.md`.

## Requirements

- [Zig](https://ziglang.org/download/) 0.17.1 (the project follows zig upgrades in its own code; the toolchain is not pinned).
- A 32-bit Windows executable that you own. Nothing from a game is included in this repository.

## Build

```sh
zig build
./zig-out/bin/pe-recomp --version
```

## Test

```sh
zig build test
```

Some tests need a game file or a game's header and are skipped unless you provide them:

```sh
# game-gated tests (read the executable)
zig build test -Dgame=<path-to-game.exe>

# tests that compile against pcrecomp's recomp32 headers
PE_RECOMP_RECOMP32_DIR=<pcrecomp>/runtime/recomp32 zig build test
```

Pass the game path with `-Dgame`, not only through an exported `PE_RECOMP_GAME`. Test steps are cached, so an exported variable alone can leave the gated tests reported as cached and never run. `-Dgame` makes the file an input, so the tests rerun when it changes.

## Usage

```sh
pe-recomp inspect <exe>
pe-recomp disasm <hexVA> --len <n> <exe>
pe-recomp analyze <exe> [--config <file>]
pe-recomp lift <exe> --function <hexVA> [--base <hexVA>] [--config <file>] [--out <dir>]
pe-recomp lift <exe> --all [--base <hexVA>] [--config <file>] [--out <dir>] [--trace-enter]
```

- `--base` sets the address the image is rebased to (or `[image] base` in the config). The default is `0x10000000`. The lifter checks the whole image range can be reserved on the build machine and names the range if it can't.
- `--trace-enter` adds an entry log to each lifted function. It is off by default.

### Inspect

- The input is the path to the executable, not a folder.
- Only 32-bit PE files are accepted (machine `0x14c`, optional-header magic `0x10b`). Anything else is rejected with one line naming the file and the reason, and exits 1.
- It lists the regular files in the executable's folder (not recursive), and never writes to the game folder.

## Config

Each game project supplies a per-game config in TOML. It is read as data only; nothing in it is executed. Lists of addresses and names live here.

```toml
[entry]
points = [0x00401000]

[seeds]
functions = [0x00402340]

[skip]
ranges = [{ start = 0x00410000, end = 0x00410100 }]

[stubs]
names = ["ExitProcess"]

[code]
allow_writable_executable = ["BEGTEXT"]

[image]
base = 0x00400000

[wrap]
functions = [0x00402000]

[fallback]
functions = [0x00403000]

[output]
extern_dispatch = [0x00401005]

[setjmp]
setjmp = 0x00404000
longjmp = 0x00404040
convention = "watcom"
```

- `[entry] points`: entry-point addresses.
- `[seeds] functions`: extra function addresses to lift.
- `[skip] ranges`: byte ranges that are data inside code. `end` is exclusive and must be greater than `start`.
- `[stubs] names`: imports to stub by name. Names use only letters, digits and underscore.
- `[code] allow_writable_executable`: section names allowed to be lifted despite being both writable and executable. Without this, lifting such a section is refused.
- `[image] base`: the build base; `--base` does the same on the command line.
- `[wrap] functions`: calls to these go to `__wrap_sub_<VA>`, which the host defines.
- `[fallback] functions`: functions (or `extern_dispatch` addresses) not to lift; the host supplies them.
- `[output] extern_functions`: names of host functions to declare in `recomp_funcs.h`.
- `[output] extern_dispatch`: mid-function addresses that other code enters; `lift --all` adds them to the dispatch table and lifts a body for each. One that cannot be lifted is listed in `fallback.txt` and the host supplies it.
- `[setjmp]`: the guest's statically linked `setjmp` and `longjmp`, and the `jmp_buf` layout they use (`watcom` is the only one so far). Both must be function starts. `lift --all` replaces their bodies, gives each direct `setjmp` call a host landing pad, and writes `pe_recomp_setjmp.c`, which the build must compile with the units. Only direct calls get a landing pad: a `longjmp` to a buffer filled any other way is reported and aborts.

The config holds no byte patches. Game projects own those.

An unknown table or key is an error, not a warning. The message names the file and the key:

```
config: game.toml: entry.pionts: unknown key
```

### Supported TOML subset

The parser accepts this subset and nothing more:

- Comments: `#` on their own line or after a value.
- Tables: `[name]` headers with bare keys (letters, digits, underscore). A table may appear once.
- Integers: decimal, or `0x` hex, with single underscores between digits (`0x0040_1000`). No sign.
- Strings: double-quoted, with only the escapes `\"` and `\\`.
- Arrays of integers or of strings. Arrays may span lines and have a trailing comma.
- Arrays of inline tables whose fields are all integers, for example `{ start = 0x00410000, end = 0x00410100 }`.

Constructs outside this subset are rejected by name, with the file and line, for example `config: unsupported TOML construct: negative integer (game.toml:4)`. Config files larger than 1 MiB are refused before parsing.

## Generated output

`lift --all` writes a directory containing:

- `units/unit_NNNN.ll`: the lifted functions, 400 per unit;
- `recomp_dispatch.c` and `recomp_funcs.h`: the dispatch table and declarations for a host;
- `pe_recomp_rt.c`: the small runtime the lifted code calls;
- `fallback.txt`: functions that were not lifted (any refused instruction), with the reason; the game must supply them;
- `refusals.txt`: instructions that became run-time traps in lifted functions;
- `manifest.txt`: counts and settings.

Generated output is not committed to this repository. Projects that consume it should write it to their own build directories.

## Using it in a game project

The first whole-game build is thotd-recomp on Linux. The change to that project, the commands and the known gaps are in `.planning/phases/06-whole-program-lift-into-a-pcrecomp-style-host/` (`06-09-thotd.patch`, `06-09-RUN-LOG.md`, `06-DIFFERENCES.md`).

### Logging which old-lifter functions still run

The game build still copies some function bodies from the old lifter. To see which of them a playthrough actually calls, build with `THOTD_LOG_OLDC=1`. Run these in a thotd-recomp checkout with the patch applied:

```sh
export PE_RECOMP=<pe-recomp>/zig-out/bin/pe-recomp
export THOTD_OLD_GEN=<folder with the old lifter's recomp_NNNN.c>   # default: src/recomp/gen
THOTD_LOG_OLDC=1 scripts/pe_recomp_run.sh --build
./zig-out/thotd_recomp "$PWD/game/thotd.exe" 2> oldc.log
grep '^\[oldc\]' oldc.log    # one line per old body, the first time it runs
```

Traps are written to the same log. A function missing from it has only not run yet, so play as much of the game as you can. Build again without the variable to turn the logging off.

## Licence

No licence has been chosen yet. Third-party code under `third_party/` keeps its own licence (Zydis, Zycore and Capstone); see the `LICENSE` files there.

## Reset

To remove all build and generated output:

```sh
rm -rf zig-out .zig-cache
```
