# Phase 3: Function discovery and indirect sites - Pattern Map

**Mapped:** 2026-12-16
**Files analyzed:** 11 (7 new, 4 modified; `src/config/config.zig` is read only)
**Analogs found:** 11 / 11 (3 exact, 6 role-match, 2 same-file extensions)

Sources read: `03-CONTEXT.md`, `03-RESEARCH.md`, `src/main.zig`, `src/disasm.zig`, `src/inspect.zig` (lines 1-190, 1484-1553), `src/x86/zydis_shim.{h,c}`, `src/x86/decode.zig`, `src/x86/histogram.zig`, `src/pe/relocs.zig`, `src/pe/pe32.zig` (110-214), `src/pe/imports.zig` (34-65, 317-376), `build.zig` (60-156).

All analog paths below are git-tracked (`git ls-files` confirmed for `src/`). No runtime mirror paths are used.

## Planner notes (carried from RESEARCH.md, not decided here)

- **D-03 vs Pitfall 5:** Literal D-03 adds no function starts. The planner needs the user's answer on Open Question 1 before writing the discovery clue code in `discover.zig`.
- **Calling-convention summary (SC4) vs discretion:** Open Question 2. The analog pattern below assumes counts only.
- **Table cap:** Open Question 3 (256-entry cap proposed). The `tables.zig` pattern below includes the cap as a constant so it is easy to change.
- **Size of `pe_insn`:** adding the operand array changes the struct size. Update `static_assert` in `zydis_shim.c:10` and `test "@sizeOf(Insn) == 196"` in `decode.zig:15-18` together. The new size is not pinned in this map; compute it from the new struct.

## File Classification

| New/Modified File | Role | Data Flow | Closest Analog | Match Quality |
|-------------------|------|-----------|----------------|---------------|
| `src/analyze.zig` (new) | controller (CLI subcommand handler) | request-response | `src/disasm.zig` `runWith`, `src/inspect.zig` `runWith` | exact |
| `src/analyze/discover.zig` (new) | service (clue pipeline, descent, function set) | batch | `src/x86/histogram.zig` `sweep` (byte-range walk, sorted results) | role-match |
| `src/analyze/tables.zig` (new) | utility (bounded table read, D-05/D-06) | transform | `src/pe/imports.zig` `readImportName` / `walkImportNames` (bounds-checked reads via `pe32` helpers) | role-match |
| `src/pe/relocs.zig` (modify: add site iterator) | utility (PE reader) | batch | `src/pe/relocs.zig` `countRelocations` (same block loop) | exact (same file) |
| `src/x86/zydis_shim.h` (modify: operand fields in `pe_insn`) | config/FFI header | transform | the existing `pe_insn` fields in the same file | exact (same file) |
| `src/x86/zydis_shim.c` (modify: copy `ops[]`, `ZydisCalcAbsoluteAddress`) | utility (FFI shim) | transform | the existing mnemonic/ISA/category copy in `pe_decode_one` | exact (same file) |
| `src/x86/decode.zig` (modify: `Insn` mirror + operand accessors + size test) | utility (FFI wrapper) | transform | the existing `Insn`, `mnemonic()`, `categoryName()` accessors | exact (same file) |
| `src/main.zig` (modify: dispatch + test import) | config (dispatch table) | request-response | `inspect` and `disasm` entries | exact |
| `src/analyze.zig` tests | test | batch | `src/inspect.zig` histogram tests (`buildSingleTextPe`, `runHistogramOnBytes`) | exact |
| `src/analyze/discover.zig` and `tables.zig` tests | test | batch | `src/x86/histogram.zig` tests (`sweep: ...`) and `src/pe/relocs.zig` tests (`relocImage`) | role-match |
| `src/config/config.zig` | config | request-response | consumed only (`entry_points`, `seeds`, `skip_ranges`) | read only |

## Pattern Assignments

### `src/analyze.zig` (controller, request-response)

**Analog:** `src/disasm.zig` (argument parsing and error reporting) plus `src/inspect.zig` (config load, protection gate, section loop).

**Signature and return convention** (`src/disasm.zig:9-15`, `src/inspect.zig:12-18`):
```zig
pub fn runWith(
    io: std.Io,
    gpa: std.mem.Allocator,
    out: *std.Io.Writer,
    err: *std.Io.Writer,
    args: []const []const u8,
) u8 {
```
Exit codes: 0 ok, 1 rejected or read failure, 2 usage (see `src/main.zig:53`).

**Usage error pattern** (`src/disasm.zig:17-24`, `src/inspect.zig:49-52`):
```zig
const path = path_opt orelse {
    err.print("inspect: missing path; usage: pe-recomp inspect <exe> [--config <file>] [--histogram]\n", .{}) catch {};
    return 2;
};
```
Use the `analyze:` prefix on every stderr line. Usage errors come before any file read.

**Read-only file load and PE identify** (`src/inspect.zig:55-78`):
```zig
const st = std.Io.Dir.cwd().statFile(io, path, .{}) catch |e| {
    err.print("inspect: {s}: cannot read ({s})\n", .{ path, @errorName(e) }) catch {};
    return 1;
};
if (st.kind == .directory) { ... return 1; }
const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |e| { ... };
defer gpa.free(bytes);
var diag: pe32.Diag = .{};
const info = pe32.identify(bytes, &diag) catch |e| {
    var buf: [160]u8 = undefined;
    err.print("inspect: {s}: rejected: {s}\n", .{ path, pe32.reason(e, diag, &buf) }) catch {};
    return 1;
};
const layout = pe32.readLayout(gpa, bytes, info) catch |e| {
    err.print("inspect: {s}: rejected: {s}\n", .{ path, pe32.layoutReason(e) }) catch {};
    return 1;
};
defer layout.deinit(gpa);
```

**Protection gate before any decode** (`src/disasm.zig:85-100`): call `protect.check(gpa, bytes, layout, &.{})`, then refuse with `verdict.refusal`. `analyze` must do the same before discovery (the histogram path in `inspect.zig:172` only sweeps when `refusal == null`).

**Config load, loaded before any output so a config error leaves stdout empty** (`src/inspect.zig:124-135`):
```zig
var cfg_file: ?config.Config = null;
defer if (cfg_file) |*c| c.deinit();
if (cfg_path) |p| {
    var cdiag: config.ConfigError = .{};
    cfg_file = config.load(io, gpa, p, &cdiag) catch |e| {
        switch (e) {
            error.ConfigInvalid => err.print("{f}\n", .{cdiag}) catch {},
            error.OutOfMemory => err.print("inspect: config: out of memory\n", .{}) catch {},
        }
        return 1;
    };
}
```
Use `cfg.seeds` and `cfg.entry_points` (`src/config/config.zig:15-16`) as the seed inputs. Use `cfg.skip_ranges` (`Range { start, end }`, config.zig:10) for D-08.

**Code section selection** (`src/inspect.zig:173-181`, research Pitfall 2 confirms `BEGTEXT` is the only executable section on thotd):
```zig
for (layout.sections) |s| {
    if (!pe32.isExecutable(s.characteristics)) continue;
    const has_file = pe32.hasFileBytes(s);
    const sec_offset: usize = if (has_file) @as(usize, @intCast(s.pointer_to_raw_data)) else 0;
    const data: []const u8 = if (has_file and sec_offset < bytes.len)
        bytes[sec_offset .. sec_offset + @min(@as(usize, @intCast(s.size_of_raw_data)), bytes.len - sec_offset)]
    else
        &.{};
    const sec_va = layout.image_base +% s.virtual_address;
```
Use the wrapping `+%` as shown. Do not match `.text` by name.

**Output pattern:** `inspect` prints key=value lines (`inspect.zig:137-144`: `out.print("image image_base=0x{x:0>8} entry_rva=0x{x:0>8} entry_va=0x{x:0>8}\n", ...)`). `analyze` follows the discretion shape: one `0x<VA> size=<n> clue=<name>` line per function (sorted by VA), then the total, then unresolved sites and tables. Use `{x:0>8}` for every VA.

**Test pattern to copy:** see the "Shared: synthetic PE tests" section below.

---

### `src/analyze/discover.zig` (service, batch)

**Analog:** `src/x86/histogram.zig` (`sweep`, lines 160-221). It is the only existing byte-range walk over the code section, and it already has the right shape: allocator in, result struct out, `va +% offset` wrapping, one-byte resync, and sorted output.

**Walk and advance pattern** (`src/x86/histogram.zig:188-208`):
```zig
var offset: usize = 0;
while (offset < bytes.len) {
    const cur_va = va +% @as(u32, @truncate(offset));
    const decoded = decode.decodeOne(bytes[offset..], cur_va);
    if (decoded.ok) {
        const len: usize = decoded.insn.length;
        if (len == 0 or len > bytes.len - offset) {
            recordUndecodable(&result, bytes, offset, cur_va, decoded.insn.status);
            offset += 1;
            continue;
        }
        ...
        offset += len;
    } else {
        recordUndecodable(&result, bytes, offset, cur_va, decoded.insn.status);
        offset += 1;
    }
}
```
Discovery differs in one way: it decodes from function starts (a worklist), not a linear sweep, and it must skip table bytes (D-05, Pitfall 7). Keep the `len == 0 or len > remaining` guard. Keep `recordUndecodable` semantics (count every failure, sample the first N, Phase 2 D-03).

**Result struct and deinit pattern** (`src/x86/histogram.zig:69-101`): a `Result` struct with `countOf` / `samples` accessors and a `deinit(self: *Result, gpa)` that frees owned keys. Copy the `errdefer` cleanup at `histogram.zig:180-186` for any map that owns its keys.

**Sorted output (BLD-02):** `histogram.zig:103-117` (`topLessThan`, `insertTop`) uses `std.mem.sort` with a comparator. For function and site lists, sort by VA ascending, with `std.mem.sort(T, slice, {}, lessThanVa)`. Do not iterate a hash map to produce output.

**Clue record (D-01):** no analog exists. Define a small enum (`entry`, `seed`, `call`, `data_ptr`, `jmp_tail`, `thunk`) and a struct `{ va, size, clue }`. Use `.@"..."` tag names only if needed; plain names are fine.

**Rejection record (D-02):** no analog. Use the same `{ va, reason }` shape as `histogram.Undecodable` (`histogram.zig:20-25`), with a `reason: []const u8` pointing at string literals, as `relocs.reason` does (`relocs.zig:54-58`).

**Error set and reason function:** copy the pattern of `imports.zig:34-63` or `relocs.zig:48-59`: a named `error{...}` set plus `pub fn reason(err) []const u8` with a `switch`.

---

### `src/analyze/tables.zig` (utility, transform)

**Analog:** `src/pe/imports.zig` (`readImportName`, lines 327-347; `walkImportNames`, lines 350-376). These read fixed-size records through `pe32` helpers with explicit bounds checks.

**Read-through-RVA pattern** (`src/pe/imports.zig:334-338`):
```zig
const off: usize = pe32.rvaToOffset(sections, rva) orelse return error.NameOutOfRange;
if (off + import_by_name_hint_len > bytes.len) return error.NameOutOfRange;
```
Table reads (D-06) use the same shape: `rvaToOffset` once, then read each dword only while `off + 4 <= bytes.len` and the entry VA lies in an executable section (`pe32.sectionForRva` + `pe32.isExecutable`).

**Bounded loop with u64 limit** (`src/pe/imports.zig:360-362`, `src/pe/relocs.zig:76-77`):
```zig
const start: u64 = pe32.rvaToOffset(sections, dir.rva) orelse return error.NameOutOfRange;
const limit: u64 = @min(start + dir.size, bytes.len);
var pos: u64 = start;
```
Use `@min` with the section end, as in `relocs.zig:77`, so a table cannot run past the code section (research threat pattern "table read past section end").

**Read dword:** `std.mem.readInt(u32, bytes[p..][0..4], .little)` (`imports.zig:371`, `relocs.zig:88`).

**Cap constant:** none. D-06 is resolved as no cap (user default); do not add `max_table_entries`. (Open Question 3 proposed 256; the user chose no cap.)

**Table output:** one value per table `{ va, entries }`, printed by the caller as `table at 0x... entries=<n>`. The `entries=0` line must still print (research Open Question 3).

**Overlap:** `relocs.zig` block iteration (`relocs.zig:86-122`) is the source of table runs (D-05). Build the table run list from the new site iterator, not from a second parse.

---

### `src/pe/relocs.zig` (modify: add HIGHLOW site iterator, utility, batch)

**Analog:** `countRelocations` in the same file (`relocs.zig:66-125`). The new API reuses its block loop and bounds checks verbatim and returns site RVAs instead of counts.

**Block loop to reuse** (`src/pe/relocs.zig:71-100`):
```zig
const reloc_dir = pe32.directory(layout.dirs, 5);
if (reloc_dir.rva == 0 or reloc_dir.size == 0) { ... }
const start: u64 = pe32.rvaToOffset(layout.sections, reloc_dir.rva) orelse return error.OutOfMemory;
const limit: u64 = @min(start + reloc_dir.size, bytes.len);
var pos: u64 = start;
while (pos < limit) {
    if (pos + 8 > limit) return error.BlockInvalid;
    const page_rva = std.mem.readInt(u32, bytes[@intCast(pos)..][0..4], .little);
    const block_size = std.mem.readInt(u32, bytes[@intCast(pos + 4)..][0..4], .little);
    if (block_size < 8) return error.BlockInvalid;
    if (pos + block_size > limit) return error.BlockInvalid;
```

**HIGHLOW decision to copy** (`relocs.zig:102-110`):
```zig
const reloc_type = entry >> 12;
const offset = entry & 0xFFF;
if (reloc_type == 0) continue; // ABSOLUTE - skip
if (reloc_type == 3) { // HIGHLOW
    const target_rva = page_rva + offset;
```
Note `page_rva + offset` has no wrap guard here. The new iterator should use `+%` or check the sum against `u32` max, per the research threat pattern "VA arithmetic wrap".

**Add:** `pub fn highlowSites(gpa, bytes, layout) RelocError![]u32` returning each target RVA (sorted ascending), with the same errors. Add a test with the same shape as `relocs.zig:158-192`, asserting `sites.len == counts.highlow_total` on the same synthetic image. The env-gated thotd test (`relocs.zig:287-324`, expects `50632`) should also assert the site count equals `highlow_total`.

**Synthetic fixtures:** reuse `relocImage`, `put32`, `put16`, `layoutOf` (`relocs.zig:129-156`). Do not add new helpers.

---

### `src/x86/zydis_shim.h` and `src/x86/zydis_shim.c` (modify: operand export, FFI shim)

**Struct analog:** the `pe_insn` struct in `zydis_shim.h:13-21`. Add a fixed-size operand array after `text`, with plain C types only (the Zig mirror is `extern struct`).

**Copy analog:** the mnemonic copy in `zydis_shim.c:48-53` shows the bounded-copy-then-NUL pattern. Operand fields follow the same rule: copy scalars, never pointers.

**Field copy pattern** (`zydis_shim.c:46`, `:70`):
```c
out->length = (uint32_t)ins.length;
out->operand_count_visible = ins.operand_count_visible;
```
Copy `ops[i].type`, `ops[i].reg.value`, `ops[i].mem.base`, `ops[i].mem.index`, `ops[i].mem.scale`, `ops[i].mem.disp.value` (with `has_displacement`), `ops[i].imm.value.u` and `ops[i].imm.is_relative`, for `i < ins.operand_count`. The operand array `ops[ZYDIS_MAX_OPERAND_COUNT]` is already declared at `zydis_shim.c:37` and passed to the formatter at `:73`; it is never read today.

**Branch target:** add `#include <Zydis/Utils.h>` next to the existing includes (`zydis_shim.c:2-6`), then call `ZydisCalcAbsoluteAddress(&ins, &ops[0], va, &target)` (research Pattern 1, `Utils.h:75-76`). Truncate to `uint32_t`.

**Size guards (both change together):**
- `zydis_shim.c:9-10`: `/* Verify the struct is exactly 196 bytes. */` and `static_assert(sizeof(struct pe_insn) == 196, "pe_insn must be 196 bytes");`
- `decode.zig:4-18`: the `Insn` mirror and `test "@sizeOf(Insn) == 196"`.
- The header comment `zydis_shim.h:12` says "Total size: 196 bytes". Update it.

**Status constants:** keep `ZYDIS_STATUS_*` in `decode.zig:52-54` as is.

**Shim note:** `zydis_shim.c` is compiled into both the product (`build.zig:61-70`) and the oracle test module (`build.zig:106-109`). Any struct change applies to both; the oracle tests must still compile.

---

### `src/x86/decode.zig` (modify: `Insn` mirror, operand accessors, size test)

**Analog:** the existing accessors in the same file (`decode.zig:31-49`). They take `*const Insn` and return trimmed slices.

**Accessor pattern** (`src/x86/decode.zig:31-34`):
```zig
/// Convert the mnemonic buffer to a trimmed slice.
pub fn mnemonic(insn: *const Insn) []const u8 {
    return std.mem.trim(u8, &insn.mnemonic, &[_]u8{0});
}
```
For operands, add small typed accessors (for example `pub fn operandCount(insn)`, `pub fn operand(insn, i) Operand`) that return plain Zig structs. Do not expose the raw Zydis enums; compare by name, as `histogram.zig:42-67` does for ISA and category names. The register "none" constant must be checked against the Zydis `Register.h` enum before use (research, Code Examples).

**Test pattern** (`decode.zig:56-64`): decode a fixed byte slice, check `result.ok`, then check the field. Use the same style for operand tests, for example:
```zig
test "decode table DT-14: jmp [table+idx*4] memory operand" {
    const bytes = &[_]u8{ 0xff, 0x24, 0x85, 0x00, 0x10, 0x40, 0x00 };
    const result = decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    ...
}
```
Byte values: `FF 24 85 disp32` is the table form (research measurement row "Raw FF 24 85"). Compute the expected base, index and scale in the test.

---

### `src/main.zig` (modify: dispatch and test import)

**Analog:** the existing entries in the same file.

**Dispatch table** (`src/main.zig:23-28`):
```zig
const commands = [_]Command{
    .{ .name = "inspect", .handler = inspectHandler },
    .{ .name = "disasm", .handler = disasmHandler },
    .{ .name = "analyze", .handler = null },   // <- replace with analyzeHandler
    .{ .name = "lift", .handler = null },
};
```

**Handler wrapper** (`src/main.zig:32-38`):
```zig
fn disasmHandler(ctx: Ctx, args: []const []const u8) u8 {
    return disasm.runWith(ctx.io, ctx.gpa, ctx.out, ctx.err, args);
}
```
Add `const analyze = @import("analyze.zig");` at the top (next to `inspect` and `disasm`, lines 3-4) and an `analyzeHandler` that calls `analyze.runWith`.

**Usage line** (`src/main.zig:30`): update `analyze <x>` to the real form.

**Test block** (`src/main.zig:40-51`): add `_ = @import("analyze.zig");`, `_ = @import("analyze/discover.zig");`, `_ = @import("analyze/tables.zig");`. Zig only compiles tests from files that are reached through an import here.

---

### Shared: synthetic PE tests (for `analyze.zig` and `discover.zig` tests)

**Analog:** `src/inspect.zig:1486-1523` (`runHistogramOnBytes`, `buildSingleTextPe`) and `src/pe/relocs.zig:129-156`.

**Single-section code image** (`src/inspect.zig:1507-1523`). Copy this for `analyze` fixtures:
```zig
fn buildSingleTextPe(gpa: std.mem.Allocator, code: []const u8) ![]u8 {
    const bytes = try pe32.build(gpa, .{
        .sections = &.{.{
            .name = ".text",
            .virtual_size = @intCast(code.len),
            .virtual_address = 0x1000,
            .size_of_raw_data = @intCast(code.len),
            .pointer_to_raw_data = 0x400,
            .characteristics = 0x60000020,
        }},
        .file_len = 0x400 + code.len,
        .image_base = 0x00400000,
        .entry_rva = 0x1000,
    });
    @memcpy(bytes[0x400 .. 0x400 + code.len], code);
    return bytes;
}
```
`0x60000020` is code + execute + read. Add a second section (data) with `characteristics = 0xC0000040` for data-pointer tests.

**Tempdir runner** (`src/inspect.zig:1486-1505`): `testing.tmpDir`, `writeFile`, `realPathFileAlloc`, then call `runWith`. Copy it for CLI tests. It means no game bytes are committed, which matches the AGENTS.md constraint.

**Env-gated thotd test** (`src/disasm.zig:257-273`, `src/pe/relocs.zig:287-292`):
```zig
const game_path_ptr = std.c.getenv("PE_RECOMP_GAME") orelse return error.SkipZigTest;
const game_path = std.mem.span(game_path_ptr);
```
Use this for the baseline counts: function count, table count, unresolved count (record once, then pin).

**Output assertions:** `inspect.zig:1525-1533` (`countOccurrences`) and `findValueAfter` (`inspect.zig:1535-1542`) parse `key=value` output lines. Use them for `analyze` output assertions rather than exact full-text comparison.

---

### `src/config/config.zig` (read only)

Consumed as-is: `entry_points: []const u32`, `seeds: []const u32`, `skip_ranges: []const Range` (`config.zig:13-18`). No change is needed for this phase.

## Shared Patterns

### Error reporting and exit codes
**Source:** `src/disasm.zig:17-24`, `src/inspect.zig:55-78`
**Apply to:** `src/analyze.zig` and every stderr line it writes
Every stderr line starts with `analyze: <path>: ...` and ends with `\n`, with `catch {}` on the print. Exit 1 for rejection or read failure; exit 2 for usage. Reject before any stdout is written (`inspect.zig:80-83` comment).

### Rejection reasons
**Source:** `src/pe/relocs.zig:53-59`, `src/pe/imports.zig:48-63`
**Apply to:** `discover.zig` (D-02 rejections), `tables.zig` (table errors)
Named error set + `reason(err) []const u8` with a `switch`. Keep the reason strings in one function per module.

### Bounds-checked reads through `pe32`
**Source:** `src/pe/pe32.zig:158-191` (`effectiveSectionSize`, `rvaToOffset`, `sectionForRva`)
**Apply to:** `relocs.zig` additions, `tables.zig`, `discover.zig` (any VA to bytes lookup)
Never index `bytes` with an unchecked computed offset. Use `rvaToOffset`, then `off + n <= bytes.len`. Use `effectiveSectionSize` (VirtualSize 0 on Watcom, research Pitfall 2).

### Deterministic output
**Source:** `src/x86/histogram.zig:103-117`
**Apply to:** every list `analyze` prints (functions, rejected targets, tables, resolved and unresolved sites)
Sort by VA ascending before printing. Never print in hash-map order (research Don't Hand-Roll, BLD-02).

### Undecodable bytes reported, never dropped
**Source:** `src/x86/histogram.zig:137-154` (`recordUndecodable`), `src/disasm.zig:156-178`
**Apply to:** `discover.zig` decode failures
Count every failure, keep a sample of the first N, and print the status (Phase 2 D-03).

### Limits
**Source:** `src/pe/imports.zig:324-325` (`max_import_names`), `src/disasm.zig:252` (1 MiB cap)
**Apply to:** `tables.zig` (table cap), `discover.zig` (decode-count cap per function, research threat pattern "runaway descent")
Use named `const` limits at the top of the file.

## No Analog Found

| File | Role | Data Flow | Reason |
|------|------|-----------|--------|
| Function clue record (`discover.zig`, D-01) | model | batch | No record in the repo tags each start with the clue that found it. Use the `TopMnemonic` / `Undecodable` struct style from `histogram.zig:15-25`. |
| Worklist descent (`discover.zig`) | service | batch | `histogram.sweep` is linear. No recursive or worklist walker exists. Use a visited set and the `std.ArrayList` pattern from `inspect.zig:167` (`std.ArrayList(T) = .empty`, `append(gpa, ...)`). |
| Operand accessors (`decode.zig`) | utility | transform | No caller reads operands today. Build on the accessor style of `decode.zig:31-49`. |
| Thunk-run detection (D-04) | utility | batch | No analog. Use the stride-4 run loop from `relocs.zig:97-119` as the shape. |

## Metadata

**Analog search scope:** `src/` (all tracked files), `build.zig`
**Files scanned:** 15
**Pattern extraction date:** 2026-12-16
