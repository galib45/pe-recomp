const std = @import("std");
const testing = std.testing;

/// Bytes of the DOS header; anything shorter cannot be a PE file.
pub const dos_header_len = 64;
/// Offset of e_lfanew inside the DOS header.
const e_lfanew_offset = 60;
/// Machine value for 32-bit x86 (std.coff.IMAGE.FILE.MACHINE.I386).
const machine_i386: u16 = 0x14c;
/// Optional-header magic values (std.coff.OptionalHeader.Magic).
const magic_pe32: u16 = 0x10b;
const magic_pe32_plus: u16 = 0x20b;

pub const Info = struct {
    machine: u16,
    magic: u16,
    e_lfanew: u32,
};

/// Values the reason text needs. Filled in by identify before it returns an error.
pub const Diag = struct {
    machine: u16 = 0,
    magic: u16 = 0,
};

pub const IdentifyError = error{
    TooShort,
    MissingMz,
    PeOffsetOutside,
    MissingPeSignature,
    WrongMachine,
    Pe32Plus,
    NotPe32,
};

/// Identify a 32-bit x86 PE image from its bytes. Every read is bounds-checked.
pub fn identify(bytes: []const u8, diag: *Diag) IdentifyError!Info {
    if (bytes.len < dos_header_len) return error.TooShort;
    if (!std.mem.eql(u8, bytes[0..2], "MZ")) return error.MissingMz;

    // u64 arithmetic: e_lfanew is untrusted and e_lfanew + 26 must not wrap.
    // 26 = PE signature (4) + COFF header (20) + optional-header magic (2).
    const e_lfanew: u64 = std.mem.readInt(u32, bytes[e_lfanew_offset..][0..4], .little);
    if (e_lfanew + 26 > bytes.len) return error.PeOffsetOutside;
    const off: usize = @intCast(e_lfanew);

    if (!std.mem.eql(u8, bytes[off .. off + 4], "PE\x00\x00")) return error.MissingPeSignature;

    const machine = std.mem.readInt(u16, bytes[off + 4 ..][0..2], .little);
    diag.machine = machine;
    if (machine != machine_i386) return error.WrongMachine;

    const magic = std.mem.readInt(u16, bytes[off + 24 ..][0..2], .little);
    diag.magic = magic;
    if (magic == magic_pe32_plus) return error.Pe32Plus;
    if (magic != magic_pe32) return error.NotPe32;

    return .{
        .machine = machine,
        .magic = magic,
        .e_lfanew = @intCast(e_lfanew),
    };
}

/// The one-line rejection reason for an identify error. `buf` holds formatted values.
pub fn reason(err: IdentifyError, diag: Diag, buf: []u8) []const u8 {
    return switch (err) {
        error.TooShort => "not a PE file: file is shorter than the DOS header",
        error.MissingMz => "not a PE file: missing MZ signature",
        error.PeOffsetOutside => "not a PE file: PE header offset is outside the file",
        error.MissingPeSignature => "not a PE file: missing PE signature",
        error.WrongMachine => std.fmt.bufPrint(
            buf,
            "not a 32-bit x86 PE file: machine 0x{x} is not 0x14c",
            .{diag.machine},
        ) catch "not a 32-bit x86 PE file",
        error.Pe32Plus => "64-bit PE (PE32+) is not supported",
        error.NotPe32 => std.fmt.bufPrint(
            buf,
            "not a PE file: optional header magic 0x{x} is not PE32 (0x10b)",
            .{diag.magic},
        ) catch "not a PE file: optional header magic is not PE32 (0x10b)",
    };
}

/// Size of the test fixture: DOS header, PE header and a 0xe0-byte optional header.
pub const fixture_len = 376;

/// A PE32-shaped image with the given optional-header magic and machine.
/// Zero sections and zero data directories. Test use only; no game bytes.
pub fn fixture(magic: u16, machine: u16) [fixture_len]u8 {
    var b: [fixture_len]u8 = @splat(0);
    b[0] = 'M';
    b[1] = 'Z';
    std.mem.writeInt(u32, b[e_lfanew_offset..][0..4], 0x80, .little);
    b[128..132].* = .{ 'P', 'E', 0, 0 };
    std.mem.writeInt(u16, b[132..134], machine, .little);
    std.mem.writeInt(u16, b[148..150], 0xe0, .little);
    std.mem.writeInt(u16, b[152..154], magic, .little);
    return b;
}

test "identify accepts a PE32 image with machine 0x14c and magic 0x10b" {
    const bytes = fixture(magic_pe32, machine_i386);
    var diag: Diag = .{};
    const info = try identify(&bytes, &diag);
    try testing.expectEqual(@as(u16, 0x14c), info.machine);
    try testing.expectEqual(@as(u16, 0x10b), info.magic);
    try testing.expectEqual(@as(u32, 0x80), info.e_lfanew);
}

test "identify rejects a 10-byte file as shorter than the DOS header" {
    const bytes: [10]u8 = @splat(0);
    var diag: Diag = .{};
    try testing.expectError(error.TooShort, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: file is shorter than the DOS header",
        reason(error.TooShort, diag, &buf),
    );
}

test "identify rejects a 64-byte file without MZ as missing MZ signature" {
    const bytes: [64]u8 = @splat(0);
    var diag: Diag = .{};
    try testing.expectError(error.MissingMz, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: missing MZ signature",
        reason(error.MissingMz, diag, &buf),
    );
}

test "identify rejects an e_lfanew beyond the file as PE header offset outside the file" {
    var bytes: [64]u8 = @splat(0);
    bytes[0] = 'M';
    bytes[1] = 'Z';
    std.mem.writeInt(u32, bytes[60..64], 0x1000, .little);
    var diag: Diag = .{};
    try testing.expectError(error.PeOffsetOutside, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: PE header offset is outside the file",
        reason(error.PeOffsetOutside, diag, &buf),
    );
}

test "identify rejects a valid MZ and e_lfanew with no PE signature" {
    var bytes = fixture(magic_pe32, machine_i386);
    bytes[128] = 0;
    var diag: Diag = .{};
    try testing.expectError(error.MissingPeSignature, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: missing PE signature",
        reason(error.MissingPeSignature, diag, &buf),
    );
}

test "identify rejects machine 0x8664 as not 32-bit x86" {
    const bytes = fixture(magic_pe32, 0x8664);
    var diag: Diag = .{};
    try testing.expectError(error.WrongMachine, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a 32-bit x86 PE file: machine 0x8664 is not 0x14c",
        reason(error.WrongMachine, diag, &buf),
    );
}

test "identify rejects magic 0x20b as 64-bit PE32+" {
    const bytes = fixture(magic_pe32_plus, machine_i386);
    var diag: Diag = .{};
    try testing.expectError(error.Pe32Plus, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "64-bit PE (PE32+) is not supported",
        reason(error.Pe32Plus, diag, &buf),
    );
}

test "identify rejects magic 0x107 as not PE32" {
    const bytes = fixture(0x107, machine_i386);
    var diag: Diag = .{};
    try testing.expectError(error.NotPe32, identify(&bytes, &diag));
    var buf: [160]u8 = undefined;
    try testing.expectEqualStrings(
        "not a PE file: optional header magic 0x107 is not PE32 (0x10b)",
        reason(error.NotPe32, diag, &buf),
    );
}
