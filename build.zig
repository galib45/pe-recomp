const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    // BLD-03: report the compiler that is building this tool. No version pin (D-06).
    std.debug.print("zig {s}\n", .{builtin.zig_version_string});

    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    // Add include paths for Zydis and Zycore.
    root_module.addIncludePath(b.path("third_party/zydis/include"));
    root_module.addIncludePath(b.path("third_party/zydis/src"));
    root_module.addIncludePath(b.path("third_party/zycore/include"));
    root_module.addIncludePath(b.path("third_party/zycore/src"));

    // Add Zydis C sources to the root module so both exe and tests get them.
    const zydis_src = &.{
        "third_party/zydis/src/Decoder.c",
        "third_party/zydis/src/DecoderData.c",
        "third_party/zydis/src/Disassembler.c",
        "third_party/zydis/src/FormatterATT.c",
        "third_party/zydis/src/FormatterBase.c",
        "third_party/zydis/src/FormatterBuffer.c",
        "third_party/zydis/src/Formatter.c",
        "third_party/zydis/src/FormatterIntel.c",
        "third_party/zydis/src/MetaInfo.c",
        "third_party/zydis/src/Mnemonic.c",
        "third_party/zydis/src/Register.c",
        "third_party/zydis/src/Segment.c",
        "third_party/zydis/src/SharedData.c",
        "third_party/zydis/src/String.c",
        "third_party/zydis/src/Utils.c",
        "third_party/zydis/src/Zydis.c",
    };

    root_module.addCSourceFiles(.{
        .files = zydis_src,
        .flags = &.{ "-std=c11", "-DZYDIS_STATIC_BUILD", "-DZYDIS_DISABLE_ENCODER" },
    });

    // Add Zycore C sources to the root module.
    const zycore_src = &.{
        "third_party/zycore/src/Allocator.c",
        "third_party/zycore/src/ArgParse.c",
        "third_party/zycore/src/Bitset.c",
        "third_party/zycore/src/Format.c",
        "third_party/zycore/src/List.c",
        "third_party/zycore/src/String.c",
        "third_party/zycore/src/Vector.c",
        "third_party/zycore/src/Zycore.c",
    };

    root_module.addCSourceFiles(.{
        .files = zycore_src,
        .flags = &.{ "-std=c11" },
    });

    // Add our C shim.
    root_module.addCSourceFiles(.{
        .files = &.{ "src/x86/zydis_shim.c" },
        .flags = &.{ "-std=c11" },
    });

    const exe = b.addExecutable(.{
        .name = "pe-recomp",
        .root_module = root_module,
    });
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run pe-recomp");
    run_step.dependOn(&run_cmd.step);

    const unit_tests = b.addTest(.{ .root_module = root_module });
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&b.addRunArtifact(unit_tests).step);
}
