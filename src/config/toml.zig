const std = @import("std");
const testing = std.testing;

pub const ParseError = struct {
    kind: enum { syntax, unsupported } = .syntax,
    line: usize = 0,
    key: ?[]const u8 = null,
    construct: ?[]const u8 = null,
    reason: []const u8 = "",
};

pub const Error = error{ Syntax, Unsupported, OutOfMemory };

pub const IntField = struct { key: []const u8, value: u64 };
pub const InlineTable = struct { fields: []const IntField };

pub const Value = union(enum) {
    int: u64,
    string: []const u8,
    int_array: []const u64,
    string_array: []const []const u8,
    table_array: []const InlineTable,
    empty_array,
};

pub const Entry = struct { key: []const u8, value: Value };
pub const Table = struct { name: []const u8, entries: []const Entry };

pub const Document = struct {
    arena: std.heap.ArenaAllocator,
    tables: []const Table,

    pub fn deinit(self: *Document) void {
        self.arena.deinit();
    }
};

/// Escape names for the unsupported-escape error, e.g. "escape sequence \n".
/// Static storage, so the diagnostic stays valid after the document is freed.
const escape_names: [256][]const u8 = blk: {
    var names: [256][]const u8 = undefined;
    for (0..256) |i| names[i] = "escape sequence \\" ++ [_]u8{@intCast(i)};
    break :blk names;
};

fn isBare(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_';
}

fn digitValue(c: u8) ?u64 {
    return switch (c) {
        '0'...'9' => @as(u64, c - '0'),
        'a'...'f' => @as(u64, c - 'a' + 10),
        'A'...'F' => @as(u64, c - 'A' + 10),
        else => null,
    };
}

const Parser = struct {
    src: []const u8,
    pos: usize = 0,
    line: usize = 1,
    a: std.mem.Allocator,
    diag: *ParseError,

    fn peek(self: *const Parser) ?u8 {
        return if (self.pos < self.src.len) self.src[self.pos] else null;
    }

    fn peekAt(self: *const Parser, off: usize) ?u8 {
        const i = self.pos + off;
        return if (i < self.src.len) self.src[i] else null;
    }

    fn bump(self: *Parser) void {
        if (self.src[self.pos] == '\n') self.line += 1;
        self.pos += 1;
    }

    /// Skip blanks, CRs and # comments. Newlines are skipped only when `nl` is set.
    fn skipWs(self: *Parser, nl: bool) void {
        while (self.peek()) |c| {
            switch (c) {
                ' ', '\t', '\r' => self.pos += 1,
                '\n' => {
                    if (!nl) return;
                    self.bump();
                },
                '#' => {
                    while (self.peek()) |d| {
                        if (d == '\n') break;
                        self.pos += 1;
                    }
                },
                else => return,
            }
        }
    }

    fn syntaxErr(self: *Parser, reason: []const u8, key: ?[]const u8) Error {
        self.diag.* = .{ .kind = .syntax, .line = self.line, .key = key, .reason = reason };
        return error.Syntax;
    }

    fn unsupported(self: *Parser, construct: []const u8) Error {
        self.diag.* = .{
            .kind = .unsupported,
            .line = self.line,
            .construct = construct,
            .reason = "unsupported TOML construct",
        };
        return error.Unsupported;
    }

    fn endOfLine(self: *Parser) Error!void {
        self.skipWs(false);
        const c = self.peek() orelse return;
        if (c != '\n') return self.syntaxErr("unexpected text after value", null);
        self.bump();
    }

    /// Bare key, returned as a slice of the source. A following '.' is a dotted key.
    fn parseKeyName(self: *Parser) Error![]const u8 {
        const start = self.pos;
        while (self.peek()) |c| {
            if (!isBare(c)) break;
            self.pos += 1;
        }
        if (self.pos == start) return self.syntaxErr("expected a key", null);
        const name = self.src[start..self.pos];
        self.skipWs(false);
        if (self.peek() == '.') return self.unsupported("dotted key");
        return name;
    }

    fn startsWithWord(self: *const Parser, word: []const u8) bool {
        if (!std.mem.startsWith(u8, self.src[self.pos..], word)) return false;
        const after = self.pos + word.len;
        return after >= self.src.len or !isBare(self.src[after]);
    }

    /// Decimal or 0x hex integer with optional single underscores between digits.
    /// Float, date and time forms are recognised by what follows the digits.
    fn parseInt(self: *Parser) Error!u64 {
        var base: u64 = 10;
        if (std.mem.startsWith(u8, self.src[self.pos..], "0x")) {
            base = 16;
            self.pos += 2;
        }
        const start = self.pos;
        while (self.peek()) |c| {
            const ok = c == '_' or (digitValue(c) orelse base) < base;
            if (!ok) break;
            self.pos += 1;
        }
        if (base == 10) {
            switch (self.peek() orelse 0) {
                '.', 'e', 'E' => return self.unsupported("float"),
                '-' => return self.unsupported("date"),
                ':' => return self.unsupported("time"),
                else => {},
            }
        }
        const text = self.src[start..self.pos];
        if (text.len == 0) return self.syntaxErr("expected digits", null);
        if (text[0] == '_' or text[text.len - 1] == '_') {
            return self.syntaxErr("misplaced underscore in integer", null);
        }
        var v: u64 = 0;
        var prev_us = false;
        for (text) |c| {
            if (c == '_') {
                if (prev_us) return self.syntaxErr("misplaced underscore in integer", null);
                prev_us = true;
                continue;
            }
            prev_us = false;
            const d = digitValue(c).?;
            v = std.math.mul(u64, v, base) catch return self.syntaxErr("integer out of range", null);
            v = std.math.add(u64, v, d) catch return self.syntaxErr("integer out of range", null);
        }
        return v;
    }

    /// Basic string. Only `\"` and `\\` are accepted; any other escape is unsupported.
    fn parseString(self: *Parser) Error![]const u8 {
        if (std.mem.startsWith(u8, self.src[self.pos..], "\"\"\"")) {
            return self.unsupported("multi-line string");
        }
        self.pos += 1;
        var out: std.ArrayList(u8) = .empty;
        while (true) {
            const c = self.peek() orelse return self.syntaxErr("unterminated string", null);
            if (c == '\n') return self.syntaxErr("unterminated string", null);
            self.pos += 1;
            if (c == '"') break;
            if (c == '\\') {
                const e = self.peek() orelse return self.syntaxErr("unterminated string", null);
                if (e == '\n') return self.syntaxErr("unterminated string", null);
                if (e != '"' and e != '\\') return self.unsupported(escape_names[e]);
                self.pos += 1;
                try out.append(self.a, e);
                continue;
            }
            try out.append(self.a, c);
        }
        return out.toOwnedSlice(self.a);
    }

    fn parseValue(self: *Parser) Error!Value {
        const c = self.peek() orelse return self.syntaxErr("expected a value", null);
        switch (c) {
            '"' => return .{ .string = try self.parseString() },
            '[' => return self.parseArray(),
            '{' => return self.unsupported("inline table"),
            '-' => return self.unsupported("negative integer"),
            '+' => return self.unsupported("signed integer"),
            '0'...'9' => return .{ .int = try self.parseInt() },
            't', 'f' => {
                if (self.startsWithWord("true") or self.startsWithWord("false")) {
                    return self.unsupported("boolean");
                }
                return self.syntaxErr("expected a value", null);
            },
            'i', 'n' => {
                if (self.startsWithWord("inf") or self.startsWithWord("nan")) {
                    return self.unsupported("float");
                }
                return self.syntaxErr("expected a value", null);
            },
            else => return self.syntaxErr("expected a value", null),
        }
    }

    /// Integer array, string array, empty array, or array of inline tables.
    /// Arrays may span lines and contain comments; a trailing comma is allowed.
    fn parseArray(self: *Parser) Error!Value {
        self.pos += 1; // '['
        self.skipWs(true);
        if (self.peek() == ']') {
            self.pos += 1;
            return .empty_array;
        }
        if (self.peek() == '{') return self.parseTableArray();

        var ints: std.ArrayList(u64) = .empty;
        var strs: std.ArrayList([]const u8) = .empty;
        while (true) {
            const c = self.peek() orelse return self.syntaxErr("unterminated array", null);
            switch (c) {
                '"' => {
                    if (ints.items.len > 0) return self.syntaxErr("array mixes integers and strings", null);
                    try strs.append(self.a, try self.parseString());
                },
                '[' => return self.unsupported("nested array"),
                '{' => return self.unsupported("inline table"),
                else => {
                    if (strs.items.len > 0) return self.syntaxErr("array mixes integers and strings", null);
                    const v = try self.parseValue();
                    switch (v) {
                        .int => |n| try ints.append(self.a, n),
                        else => return self.syntaxErr("array element must be an integer or string", null),
                    }
                },
            }
            self.skipWs(true);
            switch (self.peek() orelse return self.syntaxErr("unterminated array", null)) {
                ',' => {
                    self.pos += 1;
                    self.skipWs(true);
                    if (self.peek() == ']') {
                        self.pos += 1;
                        break;
                    }
                },
                ']' => {
                    self.pos += 1;
                    break;
                },
                else => return self.syntaxErr("expected ',' or ']' in array", null),
            }
        }
        if (strs.items.len > 0) return .{ .string_array = try strs.toOwnedSlice(self.a) };
        return .{ .int_array = try ints.toOwnedSlice(self.a) };
    }

    /// Array of inline tables whose fields are all integers. Caller has seen the first '{'.
    fn parseTableArray(self: *Parser) Error!Value {
        var items: std.ArrayList(InlineTable) = .empty;
        while (true) {
            if (self.peek() != '{') return self.syntaxErr("expected '{' in array", null);
            self.pos += 1;
            var fields: std.ArrayList(IntField) = .empty;
            self.skipWs(false);
            if (self.peek() != '}') {
                while (true) {
                    const key = try self.parseKeyName();
                    self.skipWs(false);
                    if (self.peek() != '=') return self.syntaxErr("expected '=' after key", key);
                    self.pos += 1;
                    self.skipWs(false);
                    if (self.peek() == '{') return self.unsupported("nested inline table");
                    const v = try self.parseValue();
                    const n = switch (v) {
                        .int => |x| x,
                        else => return self.syntaxErr("inline table fields must be integers", key),
                    };
                    for (fields.items) |f| {
                        if (std.mem.eql(u8, f.key, key)) return self.syntaxErr("repeated key in inline table", key);
                    }
                    try fields.append(self.a, .{ .key = try self.a.dupe(u8, key), .value = n });
                    self.skipWs(false);
                    switch (self.peek() orelse return self.syntaxErr("unterminated inline table", null)) {
                        ',' => {
                            self.pos += 1;
                            self.skipWs(false);
                        },
                        '}' => break,
                        else => return self.syntaxErr("expected ',' or '}' in inline table", null),
                    }
                }
            }
            self.pos += 1; // '}'
            try items.append(self.a, .{ .fields = try fields.toOwnedSlice(self.a) });

            self.skipWs(true);
            switch (self.peek() orelse return self.syntaxErr("unterminated array", null)) {
                ',' => {
                    self.pos += 1;
                    self.skipWs(true);
                    if (self.peek() == ']') {
                        self.pos += 1;
                        break;
                    }
                },
                ']' => {
                    self.pos += 1;
                    break;
                },
                else => return self.syntaxErr("expected ',' or ']' in array", null),
            }
        }
        return .{ .table_array = try items.toOwnedSlice(self.a) };
    }
};

/// Parse a TOML document in the supported subset. All output lives in the returned
/// Document's arena; diagnostics in `diag` refer to `source`, not to the arena.
pub fn parse(gpa: std.mem.Allocator, source: []const u8, diag: *ParseError) Error!Document {
    diag.* = .{};
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    var p: Parser = .{ .src = source, .a = arena.allocator(), .diag = diag };

    const Build = struct {
        name: []const u8,
        entries: std.ArrayList(Entry) = .empty,
    };
    var builds: std.ArrayList(Build) = .empty;
    var cur: ?usize = null;

    while (true) {
        p.skipWs(true);
        const c = p.peek() orelse break;
        if (c == '[') {
            if (p.peekAt(1) == '[') return p.unsupported("array of tables");
            p.pos += 1;
            p.skipWs(false);
            const name = try p.parseKeyName();
            p.skipWs(false);
            if (p.peek() != ']') return p.syntaxErr("expected ']' after table name", name);
            p.pos += 1;
            for (builds.items) |b| {
                if (std.mem.eql(u8, b.name, name)) return p.syntaxErr("repeated table header", name);
            }
            try builds.append(p.a, .{ .name = try p.a.dupe(u8, name) });
            cur = builds.items.len - 1;
            try p.endOfLine();
        } else {
            const key = try p.parseKeyName();
            p.skipWs(false);
            if (p.peek() != '=') return p.syntaxErr("expected '=' after key", key);
            p.pos += 1;
            p.skipWs(false);
            const idx = cur orelse return p.syntaxErr("key before any [table] header", key);
            const value = try p.parseValue();
            for (builds.items[idx].entries.items) |e| {
                if (std.mem.eql(u8, e.key, key)) return p.syntaxErr("repeated key", key);
            }
            try builds.items[idx].entries.append(p.a, .{ .key = try p.a.dupe(u8, key), .value = value });
            try p.endOfLine();
        }
    }

    const tables = try p.a.alloc(Table, builds.items.len);
    for (builds.items, 0..) |*b, i| {
        tables[i] = .{ .name = b.name, .entries = try b.entries.toOwnedSlice(p.a) };
    }
    return .{ .arena = arena, .tables = tables };
}

test "toml: comments and blank lines are ignored" {
    const src =
        \\# leading comment
        \\
        \\[entry]   # trailing comment
        \\points = [0x00401000] # after value
        \\
    ;
    var diag: ParseError = .{};
    var doc = try parse(testing.allocator, src, &diag);
    defer doc.deinit();
    try testing.expectEqual(@as(usize, 1), doc.tables.len);
    try testing.expectEqualStrings("entry", doc.tables[0].name);
    try testing.expectEqual(@as(usize, 1), doc.tables[0].entries.len);
}

test "toml: table header and hex integer array parse" {
    const src = "[entry]\npoints = [0x00401000]\n";
    var diag: ParseError = .{};
    var doc = try parse(testing.allocator, src, &diag);
    defer doc.deinit();
    const e = doc.tables[0].entries[0];
    try testing.expectEqualStrings("points", e.key);
    try testing.expectEqual(@as(u64, 0x401000), e.value.int_array[0]);
}

test "toml: integers accept underscores and decimal" {
    const src = "[entry]\npoints = [0x0040_1000, 4198400]\n";
    var diag: ParseError = .{};
    var doc = try parse(testing.allocator, src, &diag);
    defer doc.deinit();
    const xs = doc.tables[0].entries[0].value.int_array;
    try testing.expectEqual(@as(usize, 2), xs.len);
    try testing.expectEqual(@as(u64, 0x401000), xs[0]);
    try testing.expectEqual(@as(u64, 0x401000), xs[1]);
}

test "toml: array of inline tables parses integer fields" {
    const src = "[skip]\nranges = [{ start = 0x00410000, end = 0x00410100 }]\n";
    var diag: ParseError = .{};
    var doc = try parse(testing.allocator, src, &diag);
    defer doc.deinit();
    const items = doc.tables[0].entries[0].value.table_array;
    try testing.expectEqual(@as(usize, 1), items.len);
    try testing.expectEqualStrings("start", items[0].fields[0].key);
    try testing.expectEqual(@as(u64, 0x410000), items[0].fields[0].value);
    try testing.expectEqualStrings("end", items[0].fields[1].key);
    try testing.expectEqual(@as(u64, 0x410100), items[0].fields[1].value);
}

test "toml: string array parses to its strings" {
    const src = "[stubs]\nnames = [\"ExitProcess\"]\n";
    var diag: ParseError = .{};
    var doc = try parse(testing.allocator, src, &diag);
    defer doc.deinit();
    const names = doc.tables[0].entries[0].value.string_array;
    try testing.expectEqual(@as(usize, 1), names.len);
    try testing.expectEqualStrings("ExitProcess", names[0]);
}

test "toml: a bare word is a syntax error with line and key" {
    var diag: ParseError = .{};
    try testing.expectError(error.Syntax, parse(testing.allocator, "[entry]\nx\n", &diag));
    try testing.expectEqual(@as(usize, 2), diag.line);
    try testing.expectEqualStrings("x", diag.key.?);
    try testing.expect(diag.reason.len > 0);
}

test "toml: valid TOML outside the subset is reported by construct name" {
    const cases = [_]struct { src: []const u8, construct: []const u8 }{
        .{ .src = "[e]\nv = 1.5\n", .construct = "float" },
        .{ .src = "[e]\nv = 1979-05-27\n", .construct = "date" },
        .{ .src = "[e]\na.b = 1\n", .construct = "dotted key" },
        .{ .src = "[e]\nv = \"\"\"x\"\"\"\n", .construct = "multi-line string" },
        .{ .src = "[e]\nv = [{ a = { b = 1 } }]\n", .construct = "nested inline table" },
    };
    for (cases) |c| {
        var diag: ParseError = .{};
        try testing.expectError(error.Unsupported, parse(testing.allocator, c.src, &diag));
        try testing.expect(diag.kind == .unsupported);
        try testing.expectEqualStrings(c.construct, diag.construct.?);
    }
}

test "toml: command-like and template-like text is data, not evaluated" {
    var diag: ParseError = .{};
    try testing.expectError(
        error.Syntax,
        parse(testing.allocator, "[entry]\npoints = [ $(rm -rf x) ]\n", &diag),
    );

    var diag2: ParseError = .{};
    var doc = try parse(testing.allocator, "[stubs]\nnames = [\"{{x}}\"]\n", &diag2);
    defer doc.deinit();
    try testing.expectEqualStrings("{{x}}", doc.tables[0].entries[0].value.string_array[0]);
}

test "toml: a repeated key in one table is an error naming the key" {
    var diag: ParseError = .{};
    try testing.expectError(
        error.Syntax,
        parse(testing.allocator, "[entry]\npoints = [1]\npoints = [2]\n", &diag),
    );
    try testing.expectEqualStrings("points", diag.key.?);
}

test "toml: a repeated table header is an error naming the table" {
    var diag: ParseError = .{};
    try testing.expectError(
        error.Syntax,
        parse(testing.allocator, "[entry]\npoints = [1]\n[entry]\n", &diag),
    );
    try testing.expectEqualStrings("entry", diag.key.?);
}

test "toml: negative integer and escape sequences are named unsupported constructs" {
    var d1: ParseError = .{};
    try testing.expectError(error.Unsupported, parse(testing.allocator, "[entry]\npoints = [-1]\n", &d1));
    try testing.expectEqualStrings("negative integer", d1.construct.?);
    try testing.expectEqual(@as(usize, 2), d1.line);

    var d2: ParseError = .{};
    try testing.expectError(
        error.Unsupported,
        parse(testing.allocator, "[stubs]\nnames = [\"a\\n\"]\n", &d2),
    );
    try testing.expectEqualStrings("escape sequence \\n", d2.construct.?);

    var d3: ParseError = .{};
    try testing.expectError(
        error.Unsupported,
        parse(testing.allocator, "[stubs]\nnames = [\"\\u0041\"]\n", &d3),
    );
    try testing.expectEqualStrings("escape sequence \\u", d3.construct.?);
}
