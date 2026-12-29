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

    // The runtime file that `lift --all` copies into every output folder (plan 06-06). @embedFile cannot
    // reach runtime/ from src/, so the file and a one-line wrapper are copied into one generated folder,
    // where the wrapper's @embedFile stays inside its own package. The bytes are the file's, unchanged.
    const rt_files = b.addWriteFiles();
    _ = rt_files.addCopyFile(b.path("runtime/pe_recomp_rt.c"), "pe_recomp_rt.c");
    const rt_embed = rt_files.add("pe_recomp_rt_embed.zig", "pub const source = @embedFile(\"pe_recomp_rt.c\");\n");
    root_module.addAnonymousImport("pe_recomp_rt", .{ .root_source_file = rt_embed });
    _ = rt_files.addCopyFile(b.path("runtime/pe_recomp_setjmp.c"), "pe_recomp_setjmp.c");
    const sj_embed = rt_files.add("pe_recomp_setjmp_embed.zig", "pub const source = @embedFile(\"pe_recomp_setjmp.c\");\n");
    root_module.addAnonymousImport("pe_recomp_setjmp", .{ .root_source_file = sj_embed });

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
    // `lift` probes the guest's image span in its own address space (RT-01). A fixed-address binary
    // sits at 0x01000000, inside a game's span, so the tool and the tests that lift in-process are PIE.
    exe.pie = true;
    b.installArtifact(exe);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(b.getInstallStep());
    const run_step = b.step("run", "Run pe-recomp");
    run_step.dependOn(&run_cmd.step);

    // Root module tests (existing unit tests)
    const unit_tests = b.addTest(.{ .root_module = root_module });
    unit_tests.pie = true;

    // Oracle test module: separate module with Capstone, not linked into the product.
    const oracle_test_module = b.createModule(.{
        .root_source_file = b.path("src/oracle_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    // Zydis and Zycore are needed by the oracle tests (they call decodeOne).
    oracle_test_module.addIncludePath(b.path("third_party/zydis/include"));
    oracle_test_module.addIncludePath(b.path("third_party/zydis/src"));
    oracle_test_module.addIncludePath(b.path("third_party/zycore/include"));
    oracle_test_module.addIncludePath(b.path("third_party/zycore/src"));
    oracle_test_module.addCSourceFiles(.{
        .files = zydis_src,
        .flags = &.{ "-std=c11", "-DZYDIS_STATIC_BUILD", "-DZYDIS_DISABLE_ENCODER" },
    });
    oracle_test_module.addCSourceFiles(.{
        .files = zycore_src,
        .flags = &.{ "-std=c11" },
    });
    oracle_test_module.addCSourceFiles(.{
        .files = &.{ "src/x86/zydis_shim.c" },
        .flags = &.{ "-std=c11" },
    });
    // Capstone ONLY on the oracle test module (inlined here to avoid nested function parsing issue)
    oracle_test_module.addIncludePath(b.path("third_party/capstone/include"));
    oracle_test_module.addIncludePath(b.path("third_party/capstone"));
    oracle_test_module.addIncludePath(b.path("third_party/capstone/arch/X86"));

    const capstone_core_src = &.{
        "third_party/capstone/cs.c",
        "third_party/capstone/Mapping.c",
        "third_party/capstone/MCInst.c",
        "third_party/capstone/MCInstrDesc.c",
        "third_party/capstone/MCRegisterInfo.c",
        "third_party/capstone/SStream.c",
        "third_party/capstone/utils.c",
    };

    const capstone_x86_src = &.{
        "third_party/capstone/arch/X86/X86ATTInstPrinter.c",
        "third_party/capstone/arch/X86/X86Disassembler.c",
        "third_party/capstone/arch/X86/X86DisassemblerDecoder.c",
        "third_party/capstone/arch/X86/X86InstPrinterCommon.c",
        "third_party/capstone/arch/X86/X86IntelInstPrinter.c",
        "third_party/capstone/arch/X86/X86Mapping.c",
        "third_party/capstone/arch/X86/X86Module.c",
    };

    oracle_test_module.addCSourceFiles(.{
        .files = capstone_core_src,
        .flags = &.{ "-std=c11", "-DCAPSTONE_HAS_X86", "-DCAPSTONE_USE_SYS_DYN_MEM", "-DCAPSTONE_X86_ATT_DISABLE" },
    });

    oracle_test_module.addCSourceFiles(.{
        .files = capstone_x86_src,
        .flags = &.{ "-std=c11", "-DCAPSTONE_HAS_X86", "-DCAPSTONE_USE_SYS_DYN_MEM", "-DCAPSTONE_X86_ATT_DISABLE" },
    });

    // Add the oracle shim
    oracle_test_module.addCSourceFiles(.{
        .files = &.{ "test/capstone_oracle.c" },
        .flags = &.{ "-std=c11" },
    });

    const oracle_tests = b.addTest(.{ .root_module = oracle_test_module });
    oracle_tests.pie = true;

    // -Dgame=<path>: export PE_RECOMP_GAME to both test run steps and make the game
    // file a cache input, so env-gated tests rerun when the path or contents change
    // instead of being served from a cached run that never saw the variable.
    const game = b.option([]const u8, "game", "Path to a user-supplied game executable for env-gated tests");

    const run_unit_tests = b.addRunArtifact(unit_tests);
    const run_oracle_tests = b.addRunArtifact(oracle_tests);
    if (game) |g| {
        run_unit_tests.setEnvironmentVariable("PE_RECOMP_GAME", g);
        run_unit_tests.addFileInput(.{ .cwd_relative = g });
        run_oracle_tests.setEnvironmentVariable("PE_RECOMP_GAME", g);
        run_oracle_tests.addFileInput(.{ .cwd_relative = g });
    }

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_oracle_tests.step);
}