const std = @import("std");
const toml = @import("toml.zig");
const setjmp = @import("../lift/setjmp.zig");
const testing = std.testing;

/// Config files larger than this are rejected before parsing (T-01-05).
pub const max_bytes: usize = 1024 * 1024;

pub const Failure = error{ ConfigInvalid, OutOfMemory };

pub const Range = struct { start: u32, end: u32 };

/// Per-game config as data. Owns its memory through `arena`.
pub const Config = struct {
    arena: std.heap.ArenaAllocator,
    entry_points: []const u32 = &.{},
    seeds: []const u32 = &.{},
    skip_ranges: []const Range = &.{},
    stub_names: []const []const u8 = &.{},
    allow_writable_executable: []const []const u8 = &.{},
    /// `[output] extern_functions`: C identifiers declared as `void NAME(void);` in recomp_funcs.h
    /// (plan 06-04). Game-supplied, so the generator does not need to know them.
    extern_functions: []const []const u8 = &.{},
    /// `[output] extern_dispatch` (generic, `lift --all` only): mid-function VAs that other code jumps or
    /// returns to. Each is declared `void sub_<VA8>(void);` in recomp_funcs.h and dispatched through
    /// `{VA, sub_<VA8>}` in recomp_dispatch.c. The lift writes the body, or lists the VA in fallback.txt and the
    /// game supplies it. Given in the input's coordinates,
    /// in config order; the lift shifts them by the rebase delta. A VA that is a function start is refused.
    extern_dispatch: []const u32 = &.{},
    /// `[wrap] functions` (plan 06-05): function VAs whose calls go through `__wrap_sub_<VA8>` in every unit
    /// that does not define them. Given in the input's coordinates; the lift shifts them by the rebase delta.
    wrap_functions: []const u32 = &.{},
    /// `[fallback] functions` (plan 06-08b, D-18): function VAs whose bodies are not lifted under `lift --all`;
    /// each becomes a declare. Given in the input's coordinates; the lift shifts them by the rebase delta.
    fallback_functions: []const u32 = &.{},
    /// `[setjmp]`: the guest's setjmp and longjmp and their jmp_buf convention (`lift --all` only). Given in the
    /// input's coordinates; the lift shifts them by the rebase delta.
    setjmp: ?setjmp.Config = null,
    /// `[image] base`: the base the image is rebased to. Null when the key is absent.
    image_base: ?u32 = null,

    pub fn deinit(self: *Config) void {
        self.arena.deinit();
    }
};

/// Diagnostic filled on failure. `key` is copied into `key_buf` so it stays valid
/// after the parser's memory is freed. Keep the ConfigError where you read it.
pub const ConfigError = struct {
    file: []const u8 = "",
    key: ?[]const u8 = null,
    construct: ?[]const u8 = null,
    line: usize = 0,
    reason: []const u8 = "",
    key_buf: [160]u8 = undefined,

    pub fn format(self: ConfigError, w: *std.Io.Writer) std.Io.Writer.Error!void {
        if (self.construct) |c| {
            try w.print("config: unsupported TOML construct: {s} ({s}:{d})", .{ c, self.file, self.line });
            return;
        }
        try w.print("config: {s}", .{self.file});
        if (self.line != 0) try w.print(":{d}", .{self.line});
        if (self.key) |k| try w.print(": {s}", .{k});
        try w.print(": {s}", .{self.reason});
    }
};

fn setKey(diag: *ConfigError, comptime fmt: []const u8, args: anytype) void {
    const s: []const u8 = std.fmt.bufPrint(&diag.key_buf, fmt, args) catch "(key name too long)";
    diag.key = s;
}

fn failReason(diag: *ConfigError, reason: []const u8) Failure {
    diag.reason = reason;
    return error.ConfigInvalid;
}

fn failKey(diag: *ConfigError, key: []const u8, reason: []const u8) Failure {
    setKey(diag, "{s}", .{key});
    return failReason(diag, reason);
}

/// Map a parsed TOML document onto the four D-04 lists. Unknown tables and keys are errors (D-05).
pub fn parse(gpa: std.mem.Allocator, file: []const u8, source: []const u8, diag: *ConfigError) Failure!Config {
    diag.* = .{ .file = file };
    if (source.len > max_bytes) return failReason(diag, "config file exceeds 1 MiB");

    var tdiag: toml.ParseError = .{};
    var doc = toml.parse(gpa, source, &tdiag) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Syntax => {
            diag.line = tdiag.line;
            if (tdiag.key) |k| setKey(diag, "{s}", .{k});
            return failReason(diag, tdiag.reason);
        },
        error.Unsupported => {
            diag.line = tdiag.line;
            diag.construct = tdiag.construct;
            return error.ConfigInvalid;
        },
    };
    defer doc.deinit();

    var cfg = Config{ .arena = std.heap.ArenaAllocator.init(gpa) };
    errdefer cfg.deinit();
    const a = cfg.arena.allocator();
    for (doc.tables) |t| try applyTable(a, diag, &cfg, t);
    return cfg;
}

/// Read a config file (read-only, 1 MiB cap enforced by the reader) and parse it.
pub fn load(io: std.Io, gpa: std.mem.Allocator, path: []const u8, diag: *ConfigError) Failure!Config {
    diag.* = .{ .file = path };
    const source = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(max_bytes + 1)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.StreamTooLong => return failReason(diag, "config file exceeds 1 MiB"),
        else => return failReason(diag, "cannot read file"),
    };
    defer gpa.free(source);
    return parse(gpa, path, source, diag);
}

fn applyTable(a: std.mem.Allocator, diag: *ConfigError, cfg: *Config, t: toml.Table) Failure!void {
    if (std.mem.eql(u8, t.name, "entry")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "points")) return unknownKey(diag, t.name, e.key);
            cfg.entry_points = try u32List(a, diag, "entry.points", e.value);
        }
    } else if (std.mem.eql(u8, t.name, "seeds")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "functions")) return unknownKey(diag, t.name, e.key);
            cfg.seeds = try u32List(a, diag, "seeds.functions", e.value);
        }
    } else if (std.mem.eql(u8, t.name, "skip")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "ranges")) return unknownKey(diag, t.name, e.key);
            cfg.skip_ranges = try rangeList(a, diag, e.value);
        }
    } else if (std.mem.eql(u8, t.name, "stubs")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "names")) return unknownKey(diag, t.name, e.key);
            cfg.stub_names = try nameList(a, diag, e.value);
        }
    } else if (std.mem.eql(u8, t.name, "code")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "allow_writable_executable")) return unknownKey(diag, t.name, e.key);
            cfg.allow_writable_executable = try stringList(a, diag, "code.allow_writable_executable", e.value);
        }
    } else if (std.mem.eql(u8, t.name, "image")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "base")) return unknownKey(diag, t.name, e.key);
            cfg.image_base = try imageBase(diag, e.value);
        }
    } else if (std.mem.eql(u8, t.name, "output")) {
        for (t.entries) |e| {
            if (std.mem.eql(u8, e.key, "extern_dispatch")) {
                cfg.extern_dispatch = try functionList(a, diag, "output.extern_dispatch", e.value);
            } else if (std.mem.eql(u8, e.key, "extern_functions")) {
                cfg.extern_functions = try externNameList(a, diag, e.value);
            } else {
                return unknownKey(diag, t.name, e.key);
            }
        }
    } else if (std.mem.eql(u8, t.name, "wrap")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "functions")) return unknownKey(diag, t.name, e.key);
            cfg.wrap_functions = try functionList(a, diag, "wrap.functions", e.value);
        }
    } else if (std.mem.eql(u8, t.name, "fallback")) {
        for (t.entries) |e| {
            if (!std.mem.eql(u8, e.key, "functions")) return unknownKey(diag, t.name, e.key);
            cfg.fallback_functions = try functionList(a, diag, "fallback.functions", e.value);
        }
    } else if (std.mem.eql(u8, t.name, "setjmp")) {
        cfg.setjmp = try setjmpPair(diag, t);
    } else {
        return failKey(diag, t.name, "unknown table");
    }
}

fn unknownKey(diag: *ConfigError, table: []const u8, key: []const u8) Failure {
    setKey(diag, "{s}.{s}", .{ table, key });
    return failReason(diag, "unknown key");
}

/// `[setjmp]`: `setjmp` and `longjmp` (function VAs) and `convention` (a name), all required.
fn setjmpPair(diag: *ConfigError, t: toml.Table) Failure!setjmp.Config {
    var set_va: ?u32 = null;
    var long_va: ?u32 = null;
    var convention: ?setjmp.Convention = null;
    for (t.entries) |e| {
        if (std.mem.eql(u8, e.key, "setjmp")) {
            set_va = try functionVa(diag, "setjmp.setjmp", e.value);
        } else if (std.mem.eql(u8, e.key, "longjmp")) {
            long_va = try functionVa(diag, "setjmp.longjmp", e.value);
        } else if (std.mem.eql(u8, e.key, "convention")) {
            const name = switch (e.value) {
                .string => |s| s,
                else => return failKey(diag, "setjmp.convention", "expected a string"),
            };
            convention = std.meta.stringToEnum(setjmp.Convention, name) orelse
                return failKey(diag, "setjmp.convention", "unknown convention (known: watcom)");
        } else return unknownKey(diag, t.name, e.key);
    }
    const c: setjmp.Config = .{
        .setjmp = set_va orelse return failKey(diag, "setjmp.setjmp", "missing"),
        .longjmp = long_va orelse return failKey(diag, "setjmp.longjmp", "missing"),
        .convention = convention orelse return failKey(diag, "setjmp.convention", "missing"),
    };
    if (c.setjmp == c.longjmp) return failKey(diag, "setjmp.longjmp", "same VA as setjmp.setjmp");
    return c;
}

fn functionVa(diag: *ConfigError, key: []const u8, value: toml.Value) Failure!u32 {
    return switch (value) {
        .int => |x| std.math.cast(u32, x) orelse failKey(diag, key, "value exceeds u32"),
        else => failKey(diag, key, "expected an integer"),
    };
}

fn u32List(a: std.mem.Allocator, diag: *ConfigError, key: []const u8, value: toml.Value) Failure![]const u32 {
    switch (value) {
        .empty_array => return &.{},
        .int_array => |xs| {
            const out = try a.alloc(u32, xs.len);
            for (xs, 0..) |x, i| {
                out[i] = std.math.cast(u32, x) orelse return failKey(diag, key, "value exceeds u32");
            }
            return out;
        },
        else => return failKey(diag, key, "expected an integer array"),
    }
}

/// `[wrap] functions` and `[fallback] functions`: a list of VAs, each named once. A repeated VA is an error,
/// not a silent merge (plan 06-05): the lists are game data, and a duplicate means the file says two things.
fn functionList(a: std.mem.Allocator, diag: *ConfigError, key: []const u8, value: toml.Value) Failure![]const u32 {
    const xs = try u32List(a, diag, key, value);
    for (xs, 0..) |x, i| {
        for (xs[0..i]) |y| {
            if (x == y) return failKey(diag, key, "duplicate function VA");
        }
    }
    return xs;
}

fn rangeList(a: std.mem.Allocator, diag: *ConfigError, value: toml.Value) Failure![]const Range {
    const key = "skip.ranges";
    switch (value) {
        .empty_array => return &.{},
        .table_array => |items| {
            const out = try a.alloc(Range, items.len);
            for (items, 0..) |item, i| {
                var start: ?u64 = null;
                var end: ?u64 = null;
                for (item.fields) |f| {
                    if (std.mem.eql(u8, f.key, "start")) {
                        start = f.value;
                    } else if (std.mem.eql(u8, f.key, "end")) {
                        end = f.value;
                    } else {
                        return failKey(diag, key, "range fields must be start and end");
                    }
                }
                const s = start orelse return failKey(diag, key, "range needs start");
                const e = end orelse return failKey(diag, key, "range needs end");
                if (e <= s) return failKey(diag, key, "end must be greater than start");
                out[i] = .{
                    .start = std.math.cast(u32, s) orelse return failKey(diag, key, "value exceeds u32"),
                    .end = std.math.cast(u32, e) orelse return failKey(diag, key, "value exceeds u32"),
                };
            }
            return out;
        },
        else => return failKey(diag, key, "expected an array of inline tables"),
    }
}

fn validStubName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    }
    return true;
}

fn nameList(a: std.mem.Allocator, diag: *ConfigError, value: toml.Value) Failure![]const []const u8 {
    const key = "stubs.names";
    switch (value) {
        .empty_array => return &.{},
        .string_array => |xs| {
            const out = try a.alloc([]const u8, xs.len);
            for (xs, 0..) |name, i| {
                if (!validStubName(name)) {
                    return failKey(diag, key, "stub name must use only letters, digits and underscore");
                }
                out[i] = try a.dupe(u8, name);
            }
            return out;
        },
        else => return failKey(diag, key, "expected a string array"),
    }
}

/// A C identifier: letters, digits and underscore, not starting with a digit. An extern name reaches
/// generated C text, so it is checked here before any write (threat T-06-08).
fn validCIdentifier(name: []const u8) bool {
    if (name.len == 0 or std.ascii.isDigit(name[0])) return false;
    for (name) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_')) return false;
    }
    return true;
}

fn externNameList(a: std.mem.Allocator, diag: *ConfigError, value: toml.Value) Failure![]const []const u8 {
    const key = "output.extern_functions";
    switch (value) {
        .empty_array => return &.{},
        .string_array => |xs| {
            const out = try a.alloc([]const u8, xs.len);
            for (xs, 0..) |name, i| {
                if (!validCIdentifier(name)) return failKey(diag, key, "extern name must be a C identifier");
                out[i] = try a.dupe(u8, name);
            }
            return out;
        },
        else => return failKey(diag, key, "expected a string array"),
    }
}

/// Why `base` cannot be an image base, or null when it can: it must be nonzero and
/// 64 KB aligned. The `lift --base` flag uses the same check.
pub fn baseProblem(base: u32) ?[]const u8 {
    if (base == 0) return "base must not be zero";
    if (base & 0xFFFF != 0) return "base must be 64 KB aligned (low 16 bits zero)";
    return null;
}

fn imageBase(diag: *ConfigError, value: toml.Value) Failure!u32 {
    const key = "image.base";
    const v: u64 = switch (value) {
        .int => |x| x,
        else => return failKey(diag, key, "expected an integer"),
    };
    const base = std.math.cast(u32, v) orelse return failKey(diag, key, "value exceeds u32");
    if (baseProblem(base)) |why| return failKey(diag, key, why);
    return base;
}

fn stringList(a: std.mem.Allocator, diag: *ConfigError, key: []const u8, value: toml.Value) Failure![]const []const u8 {
    switch (value) {
        .empty_array => return &.{},
        .string_array => |xs| {
            const out = try a.alloc([]const u8, xs.len);
            for (xs, 0..) |name, i| {
                out[i] = try a.dupe(u8, name);
            }
            return out;
        },
        else => return failKey(diag, key, "expected a string array"),
    }
}

const d04_example =
    \\[entry]
    \\points = [0x00401000]
    \\
    \\[seeds]
    \\functions = [0x00402340]
    \\
    \\[skip]
    \\ranges = [{ start = 0x00410000, end = 0x00410100 }]
    \\
    \\[stubs]
    \\names = ["ExitProcess"]
    \\
;

test "config: the D-04 example parses verbatim" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "d04.toml", d04_example, &diag);
    defer cfg.deinit();
    try testing.expectEqualSlices(u32, &.{0x401000}, cfg.entry_points);
    try testing.expectEqualSlices(u32, &.{0x402340}, cfg.seeds);
    try testing.expectEqual(@as(usize, 1), cfg.skip_ranges.len);
    try testing.expectEqual(@as(u32, 0x410000), cfg.skip_ranges[0].start);
    try testing.expectEqual(@as(u32, 0x410100), cfg.skip_ranges[0].end);
    try testing.expectEqual(@as(usize, 1), cfg.stub_names.len);
    try testing.expectEqualStrings("ExitProcess", cfg.stub_names[0]);
}

test "config: an unknown key in a known table names file and table.key" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[entry]\npionts = [1]\n", &diag),
    );
    try testing.expectEqualStrings("game.toml", diag.file);
    try testing.expectEqualStrings("entry.pionts", diag.key.?);
}

test "config: an unknown table names the table" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[patches]\nx = 1\n", &diag),
    );
    try testing.expectEqualStrings("patches", diag.key.?);
}

test "config: a skip range whose end is not above its start fails at skip.ranges" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[skip]\nranges = [{ start = 0x10, end = 0x10 }]\n", &diag),
    );
    try testing.expectEqualStrings("skip.ranges", diag.key.?);
}

test "config: an empty source gives four empty lists" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "empty.toml", "", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 0), cfg.entry_points.len);
    try testing.expectEqual(@as(usize, 0), cfg.seeds.len);
    try testing.expectEqual(@as(usize, 0), cfg.skip_ranges.len);
    try testing.expectEqual(@as(usize, 0), cfg.stub_names.len);
}

test "config: a file over 1 MiB is rejected before parsing" {
    const gpa = testing.allocator;
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const big = try gpa.alloc(u8, max_bytes + 1);
    defer gpa.free(big);
    @memset(big, ' ');
    try tmp.dir.writeFile(io, .{ .sub_path = "big.toml", .data = big });
    const path = try tmp.dir.realPathFileAlloc(io, "big.toml", gpa);
    defer gpa.free(path);

    var diag: ConfigError = .{};
    try testing.expectError(error.ConfigInvalid, load(io, gpa, path, &diag));
    try testing.expectEqualStrings("config file exceeds 1 MiB", diag.reason);
    try testing.expect(diag.key == null);
}

test "config: a stub name outside letters, digits and underscore fails at stubs.names" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[stubs]\nnames = [\"Exit-Process\"]\n", &diag),
    );
    try testing.expectEqualStrings("stubs.names", diag.key.?);
}

test "config: an unsupported construct formats as file and line" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "x.toml", "[entry]\npoints = [-1]\n", &diag),
    );
    const text = try std.fmt.allocPrint(testing.allocator, "{f}", .{diag});
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("config: unsupported TOML construct: negative integer (x.toml:2)", text);
}

test "config: a schema error formats as file, key and reason" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "x.toml", "[entry]\npionts = [1]\n", &diag),
    );
    const text = try std.fmt.allocPrint(testing.allocator, "{f}", .{diag});
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("config: x.toml: entry.pionts: unknown key", text);
}

// ==== Task 2: [code] allow_writable_executable config key ====

test "config: [code] allow_writable_executable parses list of section names" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "game.toml", "[code]\nallow_writable_executable = [\"BEGTEXT\", \".text\"]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 2), cfg.allow_writable_executable.len);
    try testing.expectEqualStrings("BEGTEXT", cfg.allow_writable_executable[0]);
    try testing.expectEqualStrings(".text", cfg.allow_writable_executable[1]);
}

test "config: missing [code] table gives empty allow_writable_executable list" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "game.toml", "[entry]\npoints = [0x1000]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 0), cfg.allow_writable_executable.len);
}

test "config: unknown key in [code] table names file and code.key" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[code]\nallow_writeable = [\"BEGTEXT\"]\n", &diag),
    );
    try testing.expectEqualStrings("game.toml", diag.file);
    try testing.expectEqualStrings("code.allow_writeable", diag.key.?);
}

test "config: non-list value for allow_writable_executable is an error" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[code]\nallow_writable_executable = \"BEGTEXT\"\n", &diag),
    );
    try testing.expectEqualStrings("code.allow_writable_executable", diag.key.?);
}

test "config: the D-04 example still parses unchanged" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "d04.toml", d04_example, &diag);
    defer cfg.deinit();
    try testing.expectEqualSlices(u32, &.{0x401000}, cfg.entry_points);
    try testing.expectEqualSlices(u32, &.{0x402340}, cfg.seeds);
    try testing.expectEqual(@as(usize, 1), cfg.skip_ranges.len);
    try testing.expectEqual(@as(u32, 0x410000), cfg.skip_ranges[0].start);
    try testing.expectEqual(@as(u32, 0x410100), cfg.skip_ranges[0].end);
    try testing.expectEqual(@as(usize, 1), cfg.stub_names.len);
    try testing.expectEqualStrings("ExitProcess", cfg.stub_names[0]);
    // New field should be empty
    try testing.expectEqual(@as(usize, 0), cfg.allow_writable_executable.len);
}

// ==== Phase 4 plan 02: [image] base ====

test "config: [image] base parses as the chosen image base" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "game.toml", "[image]\nbase = 0x20000000\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(?u32, 0x20000000), cfg.image_base);
}

test "config: a missing [image] table leaves image_base null" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "game.toml", "[entry]\npoints = [0x1000]\n", &diag);
    defer cfg.deinit();
    try testing.expect(cfg.image_base == null);
}

test "config: an unknown key in [image] names file and image.key" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[image]\nbse = 0x20000000\n", &diag),
    );
    try testing.expectEqualStrings("game.toml", diag.file);
    try testing.expectEqualStrings("image.bse", diag.key.?);
}

test "config: an [image] base that is not 64 KB aligned fails at image.base" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[image]\nbase = 0x10001000\n", &diag),
    );
    try testing.expectEqualStrings("image.base", diag.key.?);
    try testing.expectEqualStrings("base must be 64 KB aligned (low 16 bits zero)", diag.reason);
}

test "config: an [image] base of zero fails at image.base" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[image]\nbase = 0\n", &diag),
    );
    try testing.expectEqualStrings("image.base", diag.key.?);
    try testing.expectEqualStrings("base must not be zero", diag.reason);
}

test "config: [output] extern_functions parses as the list of names, in order" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "g.toml", "[output]\nextern_functions = [\"thotd_watcom_longjmp\", \"other_fn\"]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 2), cfg.extern_functions.len);
    try testing.expectEqualStrings("thotd_watcom_longjmp", cfg.extern_functions[0]);
    try testing.expectEqualStrings("other_fn", cfg.extern_functions[1]);
}

test "config: a bad [output] extern name fails at output.extern_functions, with the file" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[output]\nextern_functions = [\"bad name\"]\n", &diag),
    );
    try testing.expectEqualStrings("output.extern_functions", diag.key.?);
    const text = try std.fmt.allocPrint(testing.allocator, "{f}", .{diag});
    defer testing.allocator.free(text);
    try testing.expectEqualStrings("config: g.toml: output.extern_functions: extern name must be a C identifier", text);
}

test "config: an extern name that starts with a digit is refused" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[output]\nextern_functions = [\"9lives\"]\n", &diag),
    );
    try testing.expectEqualStrings("output.extern_functions", diag.key.?);
}

test "config: an unknown key in [output] names file and output.key" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[output]\nextern_fns = [\"x\"]\n", &diag),
    );
    try testing.expectEqualStrings("game.toml", diag.file);
    try testing.expectEqualStrings("output.extern_fns", diag.key.?);
}

test "config: [output] extern_dispatch parses as the list of VAs, in config order" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "g.toml", "[output]\nextern_dispatch = [0x00401013, 0x00401005]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqualSlices(u32, &.{ 0x00401013, 0x00401005 }, cfg.extern_dispatch);
    try testing.expectEqual(@as(usize, 0), cfg.extern_functions.len);
}

test "config: a repeated [output] extern_dispatch VA fails at output.extern_dispatch and is not merged" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[output]\nextern_dispatch = [0x00401013, 0x00401013]\n", &diag),
    );
    try testing.expectEqualStrings("g.toml", diag.file);
    try testing.expectEqualStrings("output.extern_dispatch", diag.key.?);
    try testing.expectEqualStrings("duplicate function VA", diag.reason);
}

test "config: a missing [output] extern_dispatch gives an empty list" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "g.toml", "[output]\nextern_functions = [\"x\"]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 0), cfg.extern_dispatch.len);
}

test "config: an [image] base above u32 fails at image.base" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[image]\nbase = 0x100000000\n", &diag),
    );
    try testing.expectEqualStrings("image.base", diag.key.?);
    try testing.expectEqualStrings("value exceeds u32", diag.reason);
}

// ==== Phase 6 plan 05: [wrap] functions ====

test "config: [wrap] functions parses as the list of VAs, in order" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "g.toml", "[wrap]\nfunctions = [0x00402000, 0x0058830D]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqualSlices(u32, &.{ 0x00402000, 0x0058830D }, cfg.wrap_functions);
}

test "config: a repeated [wrap] VA fails at wrap.functions and is not merged" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[wrap]\nfunctions = [0x00402000, 0x00402000]\n", &diag),
    );
    try testing.expectEqualStrings("g.toml", diag.file);
    try testing.expectEqualStrings("wrap.functions", diag.key.?);
    try testing.expectEqualStrings("duplicate function VA", diag.reason);
}

test "config: an unknown key in [wrap] names file and wrap.key" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[wrap]\nfunction = [0x00402000]\n", &diag),
    );
    try testing.expectEqualStrings("game.toml", diag.file);
    try testing.expectEqualStrings("wrap.function", diag.key.?);
}

test "config: a missing [wrap] table gives an empty wrap list" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "game.toml", "[entry]\npoints = [0x1000]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 0), cfg.wrap_functions.len);
}

// ==== Phase 6 plan 08b: [fallback] functions ====

test "config: [fallback] functions parses as the list of VAs, in order" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "g.toml", "[fallback]\nfunctions = [0x00402000, 0x0058830D]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqualSlices(u32, &.{ 0x00402000, 0x0058830D }, cfg.fallback_functions);
    try testing.expectEqual(@as(usize, 0), cfg.wrap_functions.len);
}

test "config: a repeated [fallback] VA fails at fallback.functions and is not merged" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "g.toml", "[fallback]\nfunctions = [0x00402000, 0x00402000]\n", &diag),
    );
    try testing.expectEqualStrings("fallback.functions", diag.key.?);
    try testing.expectEqualStrings("duplicate function VA", diag.reason);
}

test "config: an unknown key in [fallback] names file and fallback.key" {
    var diag: ConfigError = .{};
    try testing.expectError(
        error.ConfigInvalid,
        parse(testing.allocator, "game.toml", "[fallback]\nfunction = [0x00402000]\n", &diag),
    );
    try testing.expectEqualStrings("game.toml", diag.file);
    try testing.expectEqualStrings("fallback.function", diag.key.?);
}

test "config: a missing [fallback] table gives an empty fallback list" {
    var diag: ConfigError = .{};
    var cfg = try parse(testing.allocator, "game.toml", "[entry]\npoints = [0x1000]\n", &diag);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 0), cfg.fallback_functions.len);
}
