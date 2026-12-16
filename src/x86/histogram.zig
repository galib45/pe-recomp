const std = @import("std");
const testing = std.testing;
const decode = @import("decode.zig");

/// Instruction groups reported by D-06, in output order.
pub const Group = enum { x87, SSE, SSE2, integer, control, other };

pub const group_count = 6;
pub const groups = [_]Group{ .x87, .SSE, .SSE2, .integer, .control, .other };

pub const max_top = 8;
pub const max_undecodable = 10;
pub const max_sample_bytes = 15;

pub const TopMnemonic = struct {
    mnemonic: []const u8,
    count: u32,
};

pub const Undecodable = struct {
    va: u32,
    bytes: [max_sample_bytes]u8,
    len: u8,
    status: u32,
};

/// Output name of a group.
pub fn groupName(group: Group) []const u8 {
    return switch (group) {
        .x87 => "x87",
        .SSE => "SSE",
        .SSE2 => "SSE2",
        .integer => "integer",
        .control => "control",
        .other => "other",
    };
}

/// Classify a decoded instruction by ISA name and category name, never by
/// numeric enum values. Order follows research Pattern 3:
/// x87, control flow, SSE, SSE2, integer, other.
pub fn classify(insn: *const decode.Insn) Group {
    const isa = decode.isaName(insn);
    if (std.mem.eql(u8, isa, "X87")) return .x87;

    const category = decode.categoryName(insn);
    const control_categories = [_][]const u8{
        "CALL", "RET", "UNCOND_BR", "COND_BR", "INTERRUPT", "SYSCALL", "SYSRET",
    };
    for (control_categories) |name| {
        if (std.mem.eql(u8, category, name)) return .control;
    }

    if (std.mem.eql(u8, isa, "SSE") or
        std.mem.eql(u8, isa, "SSE3") or
        std.mem.eql(u8, isa, "SSSE3") or
        std.mem.startsWith(u8, isa, "SSE4"))
    {
        return .SSE;
    }

    if (std.mem.eql(u8, isa, "SSE2") or std.mem.eql(u8, isa, "SSE2MMX")) return .SSE2;

    if (std.mem.eql(u8, isa, "I86") or std.mem.eql(u8, isa, "PPRO")) return .integer;

    return .other;
}

pub const Result = struct {
    counts: [group_count]u64,
    instructions: u64,
    undecodable: u64,
    top: [group_count][max_top]TopMnemonic,
    top_len: [group_count]usize,
    undecodable_samples: [max_undecodable]Undecodable,
    undecodable_sample_count: usize,
    mnemonics: [group_count]std.StringHashMap(u32),

    pub fn countOf(self: *const Result, group: Group) u64 {
        return self.counts[@intFromEnum(group)];
    }

    pub fn topOf(self: *const Result, group: Group) []const TopMnemonic {
        const gi = @intFromEnum(group);
        return self.top[gi][0..self.top_len[gi]];
    }

    pub fn samples(self: *const Result) []const Undecodable {
        return self.undecodable_samples[0..self.undecodable_sample_count];
    }

    pub fn deinit(self: *Result, gpa: std.mem.Allocator) void {
        for (&self.mnemonics) |*map| {
            var it = map.iterator();
            while (it.next()) |entry| {
                gpa.free(entry.key_ptr.*);
            }
            map.deinit();
        }
    }
};

fn topLessThan(_: void, a: TopMnemonic, b: TopMnemonic) bool {
    if (a.count != b.count) return a.count > b.count;
    return std.mem.lessThan(u8, a.mnemonic, b.mnemonic);
}

fn insertTop(list: *[max_top]TopMnemonic, len: *usize, item: TopMnemonic) void {
    if (len.* == max_top and !topLessThan({}, item, list[max_top - 1])) return;
    if (len.* < max_top) {
        list[len.*] = item;
        len.* += 1;
    } else {
        list[max_top - 1] = item;
    }
    std.mem.sort(TopMnemonic, list[0..len.*], {}, topLessThan);
}

fn recordMnemonic(
    gpa: std.mem.Allocator,
    result: *Result,
    group: Group,
    mnemonic: []const u8,
) !void {
    const map = &result.mnemonics[@intFromEnum(group)];
    if (map.getPtr(mnemonic)) |count| {
        count.* += 1;
        return;
    }
    const key = try gpa.dupe(u8, mnemonic);
    map.put(key, 1) catch |err| {
        gpa.free(key);
        return err;
    };
}

fn recordUndecodable(
    result: *Result,
    bytes: []const u8,
    offset: usize,
    va: u32,
    status: u32,
) void {
    result.undecodable += 1;
    if (result.undecodable_sample_count >= max_undecodable) return;
    const sample = &result.undecodable_samples[result.undecodable_sample_count];
    const n: usize = @min(bytes.len - offset, max_sample_bytes);
    sample.va = va;
    sample.bytes = @splat(0);
    @memcpy(sample.bytes[0..n], bytes[offset .. offset + n]);
    sample.len = @intCast(n);
    sample.status = status;
    result.undecodable_sample_count += 1;
}

/// Linear sweep of one byte range starting at `va`.
/// Successful decodes advance by instruction length; undecodable bytes count
/// once, record the first 10, and advance by exactly one byte so the sweep
/// continues (data bytes are included).
pub fn sweep(gpa: std.mem.Allocator, bytes: []const u8, va: u32) !Result {
    const empty_top: [max_top]TopMnemonic = @splat(.{ .mnemonic = "", .count = 0 });
    const empty_sample = Undecodable{
        .va = 0,
        .bytes = @splat(0),
        .len = 0,
        .status = 0,
    };
    var maps: [group_count]std.StringHashMap(u32) = undefined;
    for (&maps) |*map| map.* = std.StringHashMap(u32).init(gpa);
    var result: Result = .{
        .counts = @splat(0),
        .instructions = 0,
        .undecodable = 0,
        .top = @splat(empty_top),
        .top_len = @splat(0),
        .undecodable_samples = @splat(empty_sample),
        .undecodable_sample_count = 0,
        .mnemonics = maps,
    };
    errdefer {
        for (&result.mnemonics) |*map| {
            var cleanup_it = map.iterator();
            while (cleanup_it.next()) |entry| gpa.free(entry.key_ptr.*);
            map.deinit();
        }
    }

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
            const group = classify(&decoded.insn);
            result.counts[@intFromEnum(group)] += 1;
            result.instructions += 1;
            try recordMnemonic(gpa, &result, group, decode.mnemonic(&decoded.insn));
            offset += len;
        } else {
            recordUndecodable(&result, bytes, offset, cur_va, decoded.insn.status);
            offset += 1;
        }
    }

    for (&result.mnemonics, 0..) |*map, gi| {
        var it = map.iterator();
        while (it.next()) |entry| {
            insertTop(&result.top[gi], &result.top_len[gi], .{
                .mnemonic = entry.key_ptr.*,
                .count = entry.value_ptr.*,
            });
        }
    }

    return result;
}

fn classifyBytes(bytes: []const u8) !Group {
    const result = decode.decodeOne(bytes, 0x00401000);
    try testing.expect(result.ok);
    return classify(&result.insn);
}

test "classify: d9 c0 fld st0 is x87" {
    try testing.expectEqual(Group.x87, try classifyBytes(&.{ 0xd9, 0xc0 }));
}

test "classify: dd d8 is x87 (ISA X87 wins)" {
    try testing.expectEqual(Group.x87, try classifyBytes(&.{ 0xdd, 0xd8 }));
}

test "classify: 0f 58 c1 addps is SSE" {
    try testing.expectEqual(Group.SSE, try classifyBytes(&.{ 0x0f, 0x58, 0xc1 }));
}

test "classify: 66 0f ef c0 pxor is SSE2 not integer" {
    try testing.expectEqual(Group.SSE2, try classifyBytes(&.{ 0x66, 0x0f, 0xef, 0xc0 }));
}

test "classify: e8 10 00 00 00 call is control" {
    try testing.expectEqual(Group.control, try classifyBytes(&.{ 0xe8, 0x10, 0x00, 0x00, 0x00 }));
}

test "classify: 74 05 jz is control" {
    try testing.expectEqual(Group.control, try classifyBytes(&.{ 0x74, 0x05 }));
}

test "classify: 01 d8 add eax, ebx is integer" {
    try testing.expectEqual(Group.integer, try classifyBytes(&.{ 0x01, 0xd8 }));
}

test "classify: 0f 6e c0 movd MMX is other" {
    // Zydis reports ISA PENTIUMMMX (the MMX group is not an SSE group).
    try testing.expectEqual(Group.other, try classifyBytes(&.{ 0x0f, 0x6e, 0xc0 }));
}

test "classify: f2 0f 7c c1 haddps SSE3 is SSE" {
    // Plan 05 named cmpeqps at 0f a7 c1, which Zydis 4.1.1 rejects;
    // use a verified SSE3 ISA instruction for this behaviour.
    try testing.expectEqual(Group.SSE, try classifyBytes(&.{ 0xf2, 0x0f, 0x7c, 0xc1 }));
}

test "classify: 0f d4 c1 paddq SSE2MMX is SSE2" {
    // Resolves Open Question 4: SSE2MMX joins SSE2.
    try testing.expectEqual(Group.SSE2, try classifyBytes(&.{ 0x0f, 0xd4, 0xc1 }));
}

test "classify: 66 0f 3a 0a c1 00 roundss SSE4 is SSE" {
    // Plan 05 wrote 66 0f 3a 08 c1 00 (roundps); roundss is bytes ...0a.
    try testing.expectEqual(Group.SSE, try classifyBytes(&.{ 0x66, 0x0f, 0x3a, 0x0a, 0xc1, 0x00 }));
}

test "sweep: same mnemonic in different groups keeps separate top counts" {
    // db 0c 24 = fisttp (ISA SSE3 -> SSE); df 0c 24 = fisttp (ISA SSE3X87 -> other).
    const bytes = &[_]u8{ 0xdb, 0x0c, 0x24, 0xdf, 0x0c, 0x24 };
    var res = try sweep(testing.allocator, bytes, 0x00401000);
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), res.countOf(.SSE));
    try testing.expectEqual(@as(u64, 1), res.countOf(.other));
    try testing.expectEqual(@as(usize, 1), res.topOf(.SSE).len);
    try testing.expectEqualStrings("fisttp", res.topOf(.SSE)[0].mnemonic);
    try testing.expectEqual(@as(u32, 1), res.topOf(.SSE)[0].count);
    try testing.expectEqual(@as(usize, 1), res.topOf(.other).len);
    try testing.expectEqualStrings("fisttp", res.topOf(.other)[0].mnemonic);
    try testing.expectEqual(@as(u32, 1), res.topOf(.other)[0].count);
}

test "sweep: counts instructions, groups and undecodable bytes with one-byte resync" {
    // fld st0 (2), addps (3), call rel32 (5), then invalid 0f 04, then lone 04.
    const bytes = &[_]u8{
        0xd9, 0xc0,
        0x0f, 0x58, 0xc1,
        0xe8, 0x10, 0x00, 0x00, 0x00,
        0x0f, 0x04,
    };
    var res = try sweep(testing.allocator, bytes, 0x00401000);
    defer res.deinit(testing.allocator);

    try testing.expectEqual(@as(u64, 3), res.instructions);
    try testing.expectEqual(@as(u64, 2), res.undecodable);

    var sum: u64 = 0;
    for (groups) |g| sum += res.countOf(g);
    try testing.expectEqual(@as(u64, 3), sum);
    try testing.expectEqual(@as(u64, 1), res.countOf(.x87));
    try testing.expectEqual(@as(u64, 1), res.countOf(.SSE));
    try testing.expectEqual(@as(u64, 1), res.countOf(.control));

    const samples = res.samples();
    try testing.expectEqual(@as(usize, 2), samples.len);
    try testing.expectEqual(@as(u32, 0x0040100a), samples[0].va);
    try testing.expectEqual(@as(u8, 2), samples[0].len);
    try testing.expectEqualSlices(u8, &.{ 0x0f, 0x04 }, samples[0].bytes[0..samples[0].len]);
    try testing.expectEqual(decode.ZYDIS_STATUS_DECODING_ERROR, samples[0].status);
    try testing.expectEqual(@as(u32, 0x0040100b), samples[1].va);
    try testing.expectEqual(@as(u8, 1), samples[1].len);
    try testing.expectEqualSlices(u8, &.{0x04}, samples[1].bytes[0..samples[1].len]);
    try testing.expectEqual(decode.ZYDIS_STATUS_NO_MORE_DATA, samples[1].status);

    try testing.expectEqualStrings("fld", res.topOf(.x87)[0].mnemonic);
    try testing.expectEqualStrings("addps", res.topOf(.SSE)[0].mnemonic);
    try testing.expectEqualStrings("call", res.topOf(.control)[0].mnemonic);
}

test "sweep: steps exactly one byte past undecodable and continues decoding" {
    // 0f 04 fails; stepping to offset 1 makes 04 90 = add al, 0x90 (2 bytes).
    const bytes = &[_]u8{ 0x0f, 0x04, 0x90 };
    var res = try sweep(testing.allocator, bytes, 0x00401000);
    defer res.deinit(testing.allocator);
    try testing.expectEqual(@as(u64, 1), res.instructions);
    try testing.expectEqual(@as(u64, 1), res.undecodable);
    try testing.expectEqual(@as(usize, 1), res.samples().len);
    try testing.expectEqual(@as(u32, 0x00401000), res.samples()[0].va);
    try testing.expectEqualStrings("add", res.topOf(.integer)[0].mnemonic);
}

test "sweep: top mnemonics sort by count descending then mnemonic ascending" {
    const gpa = testing.allocator;

    // nop (90) before add (01 d8): tied at 1, so add sorts before nop.
    var tie = try sweep(gpa, &[_]u8{ 0x90, 0x01, 0xd8 }, 0x00401000);
    defer tie.deinit(gpa);
    const tie_top = tie.topOf(.integer);
    try testing.expectEqual(@as(usize, 2), tie_top.len);
    try testing.expectEqualStrings("add", tie_top[0].mnemonic);
    try testing.expectEqual(@as(u32, 1), tie_top[0].count);
    try testing.expectEqualStrings("nop", tie_top[1].mnemonic);
    try testing.expectEqual(@as(u32, 1), tie_top[1].count);

    // add twice, nop once: count descending puts add first.
    var counts = try sweep(gpa, &[_]u8{ 0x90, 0x01, 0xd8, 0x01, 0xd8 }, 0x00401000);
    defer counts.deinit(gpa);
    const count_top = counts.topOf(.integer);
    try testing.expectEqual(@as(usize, 2), count_top.len);
    try testing.expectEqualStrings("add", count_top[0].mnemonic);
    try testing.expectEqual(@as(u32, 2), count_top[0].count);
    try testing.expectEqualStrings("nop", count_top[1].mnemonic);
    try testing.expectEqual(@as(u32, 1), count_top[1].count);
}

test "sweep: keeps at most 8 top mnemonics per group and 10 undecodable samples" {
    const gpa = testing.allocator;

    // Ten distinct integer mnemonics in one group.
    const code = &[_]u8{
        0x01, 0xd8, // add
        0x90, // nop
        0x40, // inc
        0x48, // dec
        0x21, 0xd8, // and
        0x09, 0xd8, // or
        0x29, 0xd8, // sub
        0x31, 0xd8, // xor
        0x85, 0xc0, // test
        0x50, // push
    };
    var res = try sweep(gpa, code, 0x00401000);
    defer res.deinit(gpa);
    try testing.expectEqual(@as(u64, 10), res.instructions);
    try testing.expectEqual(@as(usize, 8), res.topOf(.integer).len);

    // Twelve invalid 0xff bytes: each position fails, only first 10 recorded.
    const bad: [12]u8 = @splat(0xff);
    var errs = try sweep(gpa, &bad, 0x00402000);
    defer errs.deinit(gpa);
    try testing.expectEqual(@as(u64, 12), errs.undecodable);
    try testing.expectEqual(@as(usize, 10), errs.samples().len);
    try testing.expectEqual(@as(u32, 0x00402000), errs.samples()[0].va);
    try testing.expectEqual(@as(u32, 0x00402009), errs.samples()[9].va);
}
