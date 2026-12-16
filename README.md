# pe-recomp

A static-recompilation toolkit. It lifts 32-bit x86 Windows (PE) programs to LLVM IR and builds them into native applications. Game projects use it as a library-like toolkit and supply their own distribution handling, patches and verification.

Milestone 1 targets Linux. Phase 1 is the toolkit skeleton: it builds, takes the game executable as input, reads the per-game config as data, and reports what it found. It does not decode or lift yet.

## Build

```sh
zig build
```

Run it from a clean checkout. The build prints the zig version it used. The toolchain is not pinned (D-06): the project follows zig upgrades in its own code.

```sh
./zig-out/bin/pe-recomp --version
```

## Test

```sh
zig build test
```

Game-gated tests (those that read `PE_RECOMP_GAME`) run with the game path given to the build:

```sh
zig build test -Dgame=<path-to-game.exe>
```

Do not rely on exporting `PE_RECOMP_GAME` by itself: the test run steps are cached, so an exported variable can leave them as `run test cached` and the gated tests never run. `-Dgame` makes the game file a cache input, so the tests rerun when the path or the file contents change.

## Inspect

```sh
./zig-out/bin/pe-recomp inspect <path-to-game.exe> [--config <file>]
```

- The input is the path to the executable, not a folder.
- `inspect` identifies the file as 32-bit PE (machine `0x14c`, optional-header magic `0x10b`). Anything else is rejected with one line that names the file and the reason, and exits 1.
- It lists the regular files in the executable's folder (not recursive, symlinks and subdirectories skipped), sorted by name.
- It never writes to the game folder.
- `--config <file>` loads a per-game config and reports it. The flag is implemented in plan 04 of phase 1.

## Config

The config is TOML, read as data only. Nothing in it is executed or evaluated. Every game project writes its config in this format (D-03).

Example, with the five lists:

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
```

- `[entry] points`: entry-point addresses.
- `[seeds] functions`: extra function addresses to lift.
- `[skip] ranges`: byte ranges that are data inside code. `end` is exclusive and must be greater than `start`.
- `[stubs] names`: imports to stub by name. Names use only letters, digits and underscore.
- `[code] allow_writable_executable`: list of section names that are allowed to be lifted despite being both writable and executable (D-05, discretion item). If a section has both `MEM_WRITE` and `MEM_EXECUTE` flags, lifting is refused unless the section name appears in this list.

The config holds no byte patches. Game projects own those.

An unknown table or an unknown key is an error, not a warning (D-05). The message names the file and the key:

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

### Unsupported TOML constructs

Some valid TOML is outside the subset. It is rejected by name, with the file and line:

```
config: unsupported TOML construct: negative integer (game.toml:4)
```

The names are: negative integer, signed integer, float, date, time, boolean, dotted key, multi-line string, nested inline table, inline table, nested array, and escape sequence (any escape other than `\"` and `\\`, shown as for example `escape sequence \n`).

Anything else that is not valid TOML is a syntax error that names the line and the key.

Config files larger than 1 MiB are rejected before they are parsed.

## Generated output

Generated output goes to `src/recomp/gen/`. It is gitignored and never committed (D-08). The layout matches `thotd-recomp`, so the output can be compared.

## Game files

Game files are supplied by the user. Nothing from a game is committed to this repository.

## Reset

To remove all build and generated output:

```sh
rm -rf zig-out .zig-cache src/recomp/gen
```
